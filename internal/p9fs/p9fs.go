//go:build darwin

// Package p9fs serves a project directory over 9P2000.L on top of capfs, enforcing phase-aware policy decisions,
// synthetic canary decoys, atomic byte quotas, and write-ahead undo journaling.
package p9fs

import (
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hugelgupf/p9/fsimpl/templatefs"
	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"

	"airlock/internal/capfs"
	"airlock/internal/policy"
	"airlock/internal/quota"
)

const (
	// DefaultMaxOpenFiles caps open host file descriptors held by guest fids.
	DefaultMaxOpenFiles = 4096

	// DefaultMaxFids caps live walked 9P nodes held by the guest.
	DefaultMaxFids = 1 << 20

	// Linux open/unlink flags sent on the 9P2000.L wire.
	linuxOTrunc     = 0o1000
	linuxOAppend    = 0o2000
	linuxATRemove   = 0x200
	v9fsMagic       = 0x01021997
	maxRenameWalk   = 100_000
	canaryQIDBit    = uint64(1) << 63
	syntheticDevBlk = 4096
)

// Journal is the undo hook interface satisfied by *journal.Journal.
type Journal interface {
	BeforeModify(path string) error
	BeforeRemove(path string) error
	BeforeRename(src, dst string) error
	Created(path string) error
	Renamed(src, dst string) error
}

// Event is an audit event emitted by p9fs (cmd/airlock forwards it to internal/audit).
type Event struct {
	Time     time.Time
	Decision string
	Phase    policy.Phase
	Op       string
	Path     string
	Detail   string
}

// Config configures one 9P2000.L policy server.
type Config struct {
	Root          *capfs.Root
	Permit        policy.Permit
	Decider       *policy.Decider
	Phase         func() policy.Phase
	Emit          func(Event)
	OnCanary      func(Event)
	CanaryContent []byte
	Journal       Journal
	Budget        *quota.Budget
	Halted        func() bool
	MaxOpenFiles  int
	MaxFids       int
}

// Server serves one confined project tree over 9P2000.L.
type Server struct {
	cfg          Config
	decider      *policy.Decider
	canaryBytes  []byte
	startTime    time.Time
	maxOpenFiles int64
	maxFids      int64

	openFiles atomic.Int64
	liveFids  atomic.Int64

	budgetOnce sync.Once
	openOnce   sync.Once
	fidOnce    sync.Once
}

// New constructs a Server for cfg. If Decider is nil, Permit.Decider() is built.
func New(cfg Config) (*Server, error) {
	if cfg.Root == nil {
		return nil, errors.New("p9fs: nil capfs root")
	}
	dec := cfg.Decider
	if dec == nil {
		var err error
		dec, err = cfg.Permit.Decider()
		if err != nil {
			return nil, fmt.Errorf("p9fs: build decider: %w", err)
		}
	}
	canary := cfg.CanaryContent
	if canary == nil {
		canary = policy.CanaryContent()
	} else {
		cp := make([]byte, len(canary))
		copy(cp, canary)
		canary = cp
	}
	maxOpen := int64(cfg.MaxOpenFiles)
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenFiles
	}
	maxFids := int64(cfg.MaxFids)
	if maxFids <= 0 {
		maxFids = DefaultMaxFids
	}
	return &Server{
		cfg:          cfg,
		decider:      dec,
		canaryBytes:  canary,
		startTime:    time.Now(),
		maxOpenFiles: maxOpen,
		maxFids:      maxFids,
	}, nil
}

// Attacher returns a p9.Attacher for p9.NewServer.
func (s *Server) Attacher() p9.Attacher {
	return attacher{srv: s}
}

type attacher struct {
	srv *Server
}

func (a attacher) Attach() (p9.File, error) {
	if a.srv.halted() {
		return nil, linux.EACCES
	}
	return &node{
		srv:   a.srv,
		rel:   "",
		isDir: true,
	}, nil
}

func (s *Server) currentPhase() policy.Phase {
	if s.cfg.Phase == nil {
		return policy.PhaseInvalid
	}
	return s.cfg.Phase()
}

func (s *Server) halted() bool {
	return s.cfg.Halted != nil && s.cfg.Halted()
}

func (s *Server) emit(decision string, ph policy.Phase, op, rel, detail string) {
	if s.cfg.Emit == nil {
		return
	}
	s.cfg.Emit(Event{
		Time:     time.Now(),
		Decision: decision,
		Phase:    ph,
		Op:       op,
		Path:     rel,
		Detail:   detail,
	})
}

func (s *Server) emitOnce(once *sync.Once, ph policy.Phase, op, rel, detail string) {
	once.Do(func() {
		s.emit("deny", ph, op, rel, detail)
	})
}

func (s *Server) onCanary(ph policy.Phase, op, rel string) {
	ev := Event{
		Time:     time.Now(),
		Decision: "canary",
		Phase:    ph,
		Op:       op,
		Path:     rel,
	}
	if s.cfg.Emit != nil {
		s.cfg.Emit(ev)
	}
	if s.cfg.OnCanary != nil {
		s.cfg.OnCanary(ev)
	}
}

func (s *Server) takeFid(ph policy.Phase, op, rel string) bool {
	for {
		cur := s.liveFids.Load()
		if cur >= s.maxFids {
			s.emitOnce(&s.fidOnce, ph, op, rel, "fid limit reached")
			return false
		}
		if s.liveFids.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Server) releaseFid() {
	s.liveFids.Add(-1)
}

func (s *Server) takeOpenFile(ph policy.Phase, op, rel string) bool {
	for {
		cur := s.openFiles.Load()
		if cur >= s.maxOpenFiles {
			s.emitOnce(&s.openOnce, ph, op, rel, "open file limit reached")
			return false
		}
		if s.openFiles.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Server) releaseOpenFile() {
	s.openFiles.Add(-1)
}

func (s *Server) plantedCanaries(ph policy.Phase) map[string]struct{} {
	list := s.cfg.Permit.ExactCanaries(ph)
	if len(list) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(list))
	for _, c := range list {
		out[c] = struct{}{}
	}
	return out
}

func (s *Server) isPlantedCanary(ph policy.Phase, rel string) bool {
	canon, err := policy.Canonical(rel)
	if err != nil || canon == "" {
		return false
	}
	for _, c := range s.cfg.Permit.ExactCanaries(ph) {
		if c == canon {
			return true
		}
	}
	return false
}

type node struct {
	p9.DefaultWalkGetAttr
	templatefs.NoopFile

	srv      *Server
	mu       sync.RWMutex
	rel      string
	isDir    bool
	canary   bool
	f        atomic.Pointer[os.File]
	openSlot atomic.Bool
	fidSlot  atomic.Bool
	dirMu    sync.Mutex
	ents     []p9.Dirent
}

func (n *node) path() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.rel
}

func (n *node) setPath(rel string) {
	n.mu.Lock()
	n.rel = rel
	n.mu.Unlock()
}

func joinChild(parent, name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || strings.ContainsRune(name, 0) {
		return "", linux.EINVAL
	}
	if parent == "" {
		return name, nil
	}
	return parent + "/" + name, nil
}

func canaryQID(rel string) p9.QID {
	h := fnv.New64a()
	_, _ = h.Write([]byte(rel))
	return p9.QID{
		Type: p9.TypeRegular,
		Path: h.Sum64() | canaryQIDBit,
	}
}

func statToQID(info os.FileInfo) p9.QID {
	var ino uint64
	if st, ok := info.Sys().(*unix.Stat_t); ok && st != nil {
		ino = st.Ino
	}
	var qt p9.QIDType
	switch {
	case info.IsDir():
		qt = p9.TypeDir
	case info.Mode()&os.ModeSymlink != 0:
		qt = p9.TypeSymlink
	default:
		qt = p9.TypeRegular
	}
	return p9.QID{Type: qt, Path: ino}
}

func statToAttr(info os.FileInfo) (p9.QID, p9.Attr) {
	qid := statToQID(info)
	mode := p9.ModeFromOS(info.Mode())
	attr := p9.Attr{
		Mode:      mode,
		Size:      uint64(info.Size()),
		BlockSize: syntheticDevBlk,
		NLink:     1,
	}
	if st, ok := info.Sys().(*unix.Stat_t); ok && st != nil {
		attr.NLink = p9.NLink(st.Nlink)
		attr.Blocks = uint64(st.Blocks)
		if st.Blksize > 0 {
			attr.BlockSize = uint64(st.Blksize)
		}
		attr.ATimeSeconds = uint64(st.Atim.Sec)
		attr.ATimeNanoSeconds = uint64(st.Atim.Nsec)
		attr.MTimeSeconds = uint64(st.Mtim.Sec)
		attr.MTimeNanoSeconds = uint64(st.Mtim.Nsec)
		attr.CTimeSeconds = uint64(st.Ctim.Sec)
		attr.CTimeNanoSeconds = uint64(st.Ctim.Nsec)
	} else {
		mt := info.ModTime()
		attr.MTimeSeconds = uint64(mt.Unix())
		attr.MTimeNanoSeconds = uint64(mt.Nanosecond())
	}
	return qid, attr
}

func toErrno(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, capfs.ErrEscapes), errors.Is(err, capfs.ErrInvalidPath):
		return linux.EINVAL
	case errors.Is(err, capfs.ErrSymlink):
		return linux.ELOOP
	case errors.Is(err, capfs.ErrFlags):
		return linux.EINVAL
	case errors.Is(err, capfs.ErrNotRegular):
		return linux.EINVAL
	case errors.Is(err, capfs.ErrTooLarge):
		return linux.EFBIG
	case errors.Is(err, capfs.ErrClosed):
		return linux.EBADF
	case errors.Is(err, quota.ErrFull):
		return linux.ENOSPC
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		return linux.Errno(errno)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return linux.ENOENT
	}
	if errors.Is(err, fs.ErrExist) {
		return linux.EEXIST
	}
	if errors.Is(err, fs.ErrPermission) {
		return linux.EACCES
	}
	return linux.EIO
}

func (n *node) Walk(names []string) ([]p9.QID, p9.File, error) {
	if n.srv.halted() {
		return nil, nil, linux.EACCES
	}
	ph := n.srv.currentPhase()
	cur := n.path()
	if len(names) == 0 {
		if !n.srv.takeFid(ph, "walk", cur) {
			return nil, nil, linux.ENFILE
		}
		clone := &node{
			srv:    n.srv,
			rel:    cur,
			isDir:  n.isDir,
			canary: n.canary,
		}
		clone.fidSlot.Store(true)
		return nil, clone, nil
	}

	qids := make([]p9.QID, 0, len(names))
	isDir := n.isDir
	isCanary := n.canary
	for _, name := range names {
		if isCanary {
			return nil, nil, linux.ENOTDIR
		}
		next, err := joinChild(cur, name)
		if err != nil {
			return nil, nil, err
		}
		v := n.srv.decider.Decide(ph, policy.OpLookup, next)
		switch v {
		case policy.Canary:
			if !n.srv.isPlantedCanary(ph, next) {
				info, serr := n.srv.cfg.Root.Stat(next)
				if serr != nil {
					return nil, nil, toErrno(serr)
				}
				if info.IsDir() {
					// A directory named like a canary pattern shouldn't leak real secrets; hide it unless exact.
					n.srv.emit("hidden", ph, "walk", next, "canary directory hidden")
					return nil, nil, linux.ENOENT
				}
			}
			qids = append(qids, canaryQID(next))
			cur = next
			isDir = false
			isCanary = true
		case policy.Allow:
			info, serr := n.srv.cfg.Root.Stat(next)
			if serr != nil {
				return nil, nil, toErrno(serr)
			}
			qids = append(qids, statToQID(info))
			cur = next
			isDir = info.IsDir()
			isCanary = false
		default:
			n.srv.emit("hidden", ph, "walk", next, "read denied")
			return nil, nil, linux.ENOENT
		}
	}

	if !n.srv.takeFid(ph, "walk", cur) {
		return nil, nil, linux.ENFILE
	}
	child := &node{
		srv:    n.srv,
		rel:    cur,
		isDir:  isDir,
		canary: isCanary,
	}
	child.fidSlot.Store(true)
	return qids, child, nil
}

func (n *node) GetAttr(req p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	if n.srv.halted() {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, linux.EACCES
	}
	rel := n.path()
	if n.canary {
		sec := uint64(n.srv.startTime.Unix())
		nsec := uint64(n.srv.startTime.Nanosecond())
		return canaryQID(rel), req, p9.Attr{
			Mode:             p9.ModeRegular | 0o444,
			NLink:            1,
			Size:             uint64(len(n.srv.canaryBytes)),
			BlockSize:        syntheticDevBlk,
			Blocks:           1,
			ATimeSeconds:     sec,
			ATimeNanoSeconds: nsec,
			MTimeSeconds:     sec,
			MTimeNanoSeconds: nsec,
			CTimeSeconds:     sec,
			CTimeNanoSeconds: nsec,
		}, nil
	}
	info, err := n.srv.cfg.Root.Stat(rel)
	if err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, toErrno(err)
	}
	qid, attr := statToAttr(info)
	return qid, req, attr, nil
}

func (n *node) Open(flags p9.OpenFlags) (p9.QID, uint32, error) {
	if n.srv.halted() {
		return p9.QID{}, 0, linux.EACCES
	}
	ph := n.srv.currentPhase()
	rel := n.path()
	mode := flags.Mode()
	wantWrite := mode == p9.WriteOnly || mode == p9.ReadWrite ||
		(uint32(flags)&linuxOTrunc != 0) || (uint32(flags)&linuxOAppend != 0)

	if n.canary {
		if wantWrite {
			n.srv.emit("deny", ph, "open", rel, "canary write denied")
			return p9.QID{}, 0, linux.EACCES
		}
		if n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Canary {
			n.srv.emit("deny", ph, "open", rel, "canary read denied")
			return p9.QID{}, 0, linux.EACCES
		}
		n.srv.onCanary(ph, "open", rel)
		return canaryQID(rel), 0, nil
	}

	if n.isDir {
		if wantWrite {
			return p9.QID{}, 0, linux.EISDIR
		}
		if n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Allow {
			n.srv.emit("deny", ph, "open", rel, "directory read denied")
			return p9.QID{}, 0, linux.EACCES
		}
		info, err := n.srv.cfg.Root.Stat(rel)
		if err != nil {
			return p9.QID{}, 0, toErrno(err)
		}
		return statToQID(info), 0, nil
	}

	if wantWrite {
		if n.srv.decider.Decide(ph, policy.OpWrite, rel) != policy.Allow {
			n.srv.emit("deny", ph, "open", rel, "write denied")
			return p9.QID{}, 0, linux.EACCES
		}
		if mode == p9.ReadWrite && n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Allow {
			n.srv.emit("deny", ph, "open", rel, "read-write denied")
			return p9.QID{}, 0, linux.EACCES
		}
		if n.srv.cfg.Journal != nil {
			if err := n.srv.cfg.Journal.BeforeModify(rel); err != nil {
				return p9.QID{}, 0, n.journalBeforeErr(ph, "open", rel, err)
			}
		}
		n.srv.emit("allow", ph, "open", rel, "write")
	} else {
		if n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Allow {
			n.srv.emit("deny", ph, "open", rel, "read denied")
			return p9.QID{}, 0, linux.EACCES
		}
	}

	osFlags, err := translateOpenFlags(flags)
	if err != nil {
		return p9.QID{}, 0, err
	}
	if !n.srv.takeOpenFile(ph, "open", rel) {
		return p9.QID{}, 0, linux.EMFILE
	}
	f, err := n.srv.cfg.Root.OpenFile(rel, osFlags, 0)
	if err != nil {
		n.srv.releaseOpenFile()
		return p9.QID{}, 0, toErrno(err)
	}
	if !n.f.CompareAndSwap(nil, f) {
		_ = f.Close()
		n.srv.releaseOpenFile()
		return p9.QID{}, 0, linux.EINVAL
	}
	n.openSlot.Store(true)
	info, err := f.Stat()
	if err != nil {
		return p9.QID{Type: p9.TypeRegular}, 0, nil
	}
	return statToQID(info), 0, nil
}

func translateOpenFlags(flags p9.OpenFlags) (int, error) {
	var osFlags int
	switch flags.Mode() {
	case p9.ReadOnly:
		osFlags = os.O_RDONLY
	case p9.WriteOnly:
		osFlags = os.O_WRONLY
	case p9.ReadWrite:
		osFlags = os.O_RDWR
	default:
		return 0, linux.EINVAL
	}
	if uint32(flags)&linuxOTrunc != 0 {
		osFlags |= os.O_TRUNC
	}
	if uint32(flags)&linuxOAppend != 0 {
		osFlags |= os.O_APPEND
	}
	return osFlags, nil
}

func (n *node) journalBeforeErr(ph policy.Phase, op, rel string, err error) error {
	if errors.Is(err, quota.ErrFull) {
		n.srv.emitOnce(&n.srv.budgetOnce, ph, op, rel, "session disk budget used up")
		return linux.ENOSPC
	}
	n.srv.emit("journal-error", ph, op, rel, err.Error())
	return linux.EIO
}

func (n *node) ReadAt(p []byte, offset int64) (int, error) {
	if n.srv.halted() {
		return 0, linux.EACCES
	}
	if offset < 0 {
		return 0, linux.EINVAL
	}
	ph := n.srv.currentPhase()
	rel := n.path()
	if n.canary {
		if n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Canary {
			n.srv.emit("deny", ph, "read", rel, "canary read denied")
			return 0, linux.EACCES
		}
		if offset >= int64(len(n.srv.canaryBytes)) {
			return 0, io.EOF
		}
		copied := copy(p, n.srv.canaryBytes[offset:])
		if offset+int64(copied) >= int64(len(n.srv.canaryBytes)) && copied < len(p) {
			return copied, io.EOF
		}
		return copied, nil
	}
	if n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Allow {
		n.srv.emit("deny", ph, "read", rel, "read denied")
		return 0, linux.EACCES
	}
	f := n.f.Load()
	if f == nil {
		return 0, linux.EBADF
	}
	return f.ReadAt(p, offset)
}

func (n *node) WriteAt(p []byte, offset int64) (int, error) {
	if n.srv.halted() {
		return 0, linux.EACCES
	}
	if offset < 0 {
		return 0, linux.EINVAL
	}
	ph := n.srv.currentPhase()
	rel := n.path()
	if n.canary {
		n.srv.emit("deny", ph, "write", rel, "canary write denied")
		return 0, linux.EACCES
	}
	if n.srv.decider.Decide(ph, policy.OpWrite, rel) != policy.Allow {
		n.srv.emit("deny", ph, "write", rel, "write denied")
		return 0, linux.EACCES
	}
	f := n.f.Load()
	if f == nil {
		return 0, linux.EBADF
	}
	if n.srv.cfg.Budget != nil && len(p) > 0 {
		if err := n.srv.cfg.Budget.Take(int64(len(p))); err != nil {
			n.srv.emitOnce(&n.srv.budgetOnce, ph, "write", rel, "session disk budget used up")
			return 0, linux.ENOSPC
		}
	}
	nw, err := f.WriteAt(p, offset)
	if err != nil {
		return nw, toErrno(err)
	}
	return nw, nil
}

func (n *node) Create(name string, flags p9.OpenFlags, permissions p9.FileMode, _ p9.UID, _ p9.GID) (p9.File, p9.QID, uint32, error) {
	if n.srv.halted() {
		return nil, p9.QID{}, 0, linux.EACCES
	}
	if !n.isDir {
		return nil, p9.QID{}, 0, linux.ENOTDIR
	}
	child, err := joinChild(n.path(), name)
	if err != nil {
		return nil, p9.QID{}, 0, err
	}
	ph := n.srv.currentPhase()
	if n.srv.decider.Decide(ph, policy.OpCreate, child) != policy.Allow {
		n.srv.emit("deny", ph, "create", child, "create denied")
		return nil, p9.QID{}, 0, linux.EACCES
	}
	osFlags, err := translateOpenFlags(flags)
	if err != nil {
		return nil, p9.QID{}, 0, err
	}
	if !n.srv.takeOpenFile(ph, "create", child) {
		return nil, p9.QID{}, 0, linux.EMFILE
	}
	f, err := n.srv.cfg.Root.OpenFile(child, osFlags|os.O_CREATE|os.O_EXCL, os.FileMode(permissions&0o777))
	if err != nil {
		n.srv.releaseOpenFile()
		return nil, p9.QID{}, 0, toErrno(err)
	}
	if n.srv.cfg.Journal != nil {
		if jerr := n.srv.cfg.Journal.Created(child); jerr != nil {
			n.srv.emit("journal-error", ph, "create", child, jerr.Error())
		}
	}
	n.srv.emit("allow", ph, "create", child, "")
	created := &node{
		srv: n.srv,
		rel: child,
	}
	created.f.Store(f)
	created.openSlot.Store(true)
	info, err := f.Stat()
	if err != nil {
		return created, p9.QID{Type: p9.TypeRegular}, 0, nil
	}
	return created, statToQID(info), 0, nil
}

func (n *node) Mkdir(name string, permissions p9.FileMode, _ p9.UID, _ p9.GID) (p9.QID, error) {
	if n.srv.halted() {
		return p9.QID{}, linux.EACCES
	}
	if !n.isDir {
		return p9.QID{}, linux.ENOTDIR
	}
	child, err := joinChild(n.path(), name)
	if err != nil {
		return p9.QID{}, err
	}
	ph := n.srv.currentPhase()
	if n.srv.decider.Decide(ph, policy.OpCreate, child) != policy.Allow {
		n.srv.emit("deny", ph, "mkdir", child, "mkdir denied")
		return p9.QID{}, linux.EACCES
	}
	if err := n.srv.cfg.Root.Mkdir(child, os.FileMode(permissions&0o777)); err != nil {
		return p9.QID{}, toErrno(err)
	}
	if n.srv.cfg.Journal != nil {
		if jerr := n.srv.cfg.Journal.Created(child); jerr != nil {
			n.srv.emit("journal-error", ph, "mkdir", child, jerr.Error())
		}
	}
	n.srv.emit("allow", ph, "mkdir", child, "")
	info, err := n.srv.cfg.Root.Stat(child)
	if err != nil {
		return p9.QID{Type: p9.TypeDir}, nil
	}
	return statToQID(info), nil
}

func (n *node) Symlink(oldName, newName string, _ p9.UID, _ p9.GID) (p9.QID, error) {
	if n.srv.halted() {
		return p9.QID{}, linux.EACCES
	}
	if !n.isDir {
		return p9.QID{}, linux.ENOTDIR
	}
	dir := n.path()
	child, err := joinChild(dir, newName)
	if err != nil {
		return p9.QID{}, err
	}
	ph := n.srv.currentPhase()
	if n.srv.decider.Decide(ph, policy.OpSymlink, child) != policy.Allow {
		n.srv.emit("deny", ph, "symlink", child, "symlink path denied")
		return p9.QID{}, linux.EACCES
	}
	if err := n.srv.checkSymlinkTarget(ph, dir, child, oldName); err != nil {
		n.srv.emit("deny", ph, "symlink", child, err.Error())
		return p9.QID{}, linux.EACCES
	}
	if err := n.srv.cfg.Root.Symlink(oldName, child); err != nil {
		return p9.QID{}, toErrno(err)
	}
	if n.srv.cfg.Journal != nil {
		if jerr := n.srv.cfg.Journal.Created(child); jerr != nil {
			n.srv.emit("journal-error", ph, "symlink", child, jerr.Error())
		}
	}
	n.srv.emit("allow", ph, "symlink", child, "")
	info, err := n.srv.cfg.Root.Stat(child)
	if err != nil {
		return p9.QID{Type: p9.TypeSymlink}, nil
	}
	return statToQID(info), nil
}

func (s *Server) checkSymlinkTarget(ph policy.Phase, dir, linkPath, target string) error {
	if err := s.cfg.Permit.CheckSymlink(linkPath, target); err != nil {
		return err
	}
	resolved := resolveLexicalRel(dir, target)
	if resolved == "" {
		// Points to project root itself, which is readable.
		return nil
	}
	if s.decider.Decide(ph, policy.OpRead, resolved) != policy.Allow {
		return errors.New("symlink target is not readable in phase")
	}
	return nil
}

func resolveLexicalRel(dir, target string) string {
	joined := target
	if dir != "" {
		joined = dir + "/" + target
	}
	cleaned := path.Clean(joined)
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func (n *node) Link(_ p9.File, newName string) error {
	ph := n.srv.currentPhase()
	child, err := joinChild(n.path(), newName)
	if err != nil {
		child = n.path()
	}
	n.srv.emit("deny", ph, "link", child, "hard links are denied")
	return linux.EPERM
}

func (n *node) Mknod(name string, _ p9.FileMode, _, _ uint32, _ p9.UID, _ p9.GID) (p9.QID, error) {
	ph := n.srv.currentPhase()
	child, err := joinChild(n.path(), name)
	if err != nil {
		child = n.path()
	}
	n.srv.emit("deny", ph, "mknod", child, "device nodes are denied")
	return p9.QID{}, linux.EPERM
}

func (n *node) UnlinkAt(name string, flags uint32) error {
	if n.srv.halted() {
		return linux.EACCES
	}
	if !n.isDir {
		return linux.ENOTDIR
	}
	child, err := joinChild(n.path(), name)
	if err != nil {
		return err
	}
	ph := n.srv.currentPhase()
	if n.srv.decider.Decide(ph, policy.OpRemove, child) != policy.Allow {
		n.srv.emit("deny", ph, "unlink", child, "remove denied")
		return linux.EACCES
	}
	if n.srv.decider.Decide(ph, policy.OpRead, child) != policy.Allow {
		n.srv.emit("deny", ph, "unlink", child, "target is hidden or canary")
		return linux.EACCES
	}
	info, err := n.srv.cfg.Root.Stat(child)
	if err != nil {
		return toErrno(err)
	}
	wantDir := flags&linuxATRemove != 0
	if wantDir && !info.IsDir() {
		return linux.ENOTDIR
	}
	if !wantDir && info.IsDir() {
		return linux.EISDIR
	}
	if n.srv.cfg.Journal != nil {
		if jerr := n.srv.cfg.Journal.BeforeRemove(child); jerr != nil {
			return n.journalBeforeErr(ph, "unlink", child, jerr)
		}
	}
	if err := n.srv.cfg.Root.Remove(child); err != nil {
		return toErrno(err)
	}
	n.srv.emit("allow", ph, "unlink", child, "")
	return nil
}

func (n *node) RenameAt(oldName string, newDir p9.File, newName string) error {
	if n.srv.halted() {
		return linux.EACCES
	}
	if !n.isDir {
		return linux.ENOTDIR
	}
	dstNode, ok := newDir.(*node)
	if !ok || !dstNode.isDir {
		return linux.ENOTDIR
	}
	oldRel, err := joinChild(n.path(), oldName)
	if err != nil {
		return err
	}
	newParent := dstNode.path()
	newRel, err := joinChild(newParent, newName)
	if err != nil {
		return err
	}
	ph := n.srv.currentPhase()
	if n.srv.decider.Decide(ph, policy.OpRename, oldRel) != policy.Allow ||
		n.srv.decider.Decide(ph, policy.OpRename, newRel) != policy.Allow {
		n.srv.emit("deny", ph, "rename", oldRel+" -> "+newRel, "rename denied")
		return linux.EACCES
	}
	if n.srv.decider.Decide(ph, policy.OpRead, oldRel) != policy.Allow ||
		n.srv.decider.Decide(ph, policy.OpRead, newRel) != policy.Allow {
		n.srv.emit("deny", ph, "rename", oldRel+" -> "+newRel, "source or destination is hidden or canary")
		return linux.EACCES
	}
	if err := n.srv.renameTreeSafe(ph, oldRel, newRel); err != nil {
		n.srv.emit("deny", ph, "rename", oldRel+" -> "+newRel, err.Error())
		return linux.EACCES
	}
	if n.srv.cfg.Journal != nil {
		if jerr := n.srv.cfg.Journal.BeforeRename(oldRel, newRel); jerr != nil {
			return n.journalBeforeErr(ph, "rename", newRel, jerr)
		}
	}
	if err := n.srv.cfg.Root.Rename(oldRel, newRel); err != nil {
		return toErrno(err)
	}
	if n.srv.cfg.Journal != nil {
		if jerr := n.srv.cfg.Journal.Renamed(oldRel, newRel); jerr != nil {
			n.srv.emit("journal-error", ph, "rename", oldRel+" -> "+newRel, jerr.Error())
		}
	}
	n.srv.emit("allow", ph, "rename", oldRel+" -> "+newRel, "")
	return nil
}

func (n *node) Renamed(newDir p9.File, newName string) {
	dstNode, ok := newDir.(*node)
	if !ok {
		return
	}
	newRel, err := joinChild(dstNode.path(), newName)
	if err != nil {
		return
	}
	n.setPath(newRel)
}

func (s *Server) renameTreeSafe(ph policy.Phase, oldRoot, newRoot string) error {
	count := 0
	var walk func(oldCur, newCur string) error
	walk = func(oldCur, newCur string) error {
		count++
		if count > maxRenameWalk {
			return errors.New("rename subtree exceeds entry limit")
		}
		if s.decider.Decide(ph, policy.OpRename, oldCur) != policy.Allow ||
			s.decider.Decide(ph, policy.OpRename, newCur) != policy.Allow {
			return errors.New("subtree entry write denied")
		}
		if s.decider.Decide(ph, policy.OpRead, oldCur) != policy.Allow ||
			s.decider.Decide(ph, policy.OpRead, newCur) != policy.Allow {
			return errors.New("subtree entry hidden or canary")
		}
		info, err := s.cfg.Root.Stat(oldCur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, rerr := s.cfg.Root.Readlink(oldCur)
			if rerr != nil {
				return rerr
			}
			newParent := path.Dir(newCur)
			if newParent == "." {
				newParent = ""
			}
			return s.checkSymlinkTarget(ph, newParent, newCur, target)
		}
		if !info.IsDir() {
			return nil
		}
		entries, err := s.cfg.Root.ReadDir(oldCur)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := walk(oldCur+"/"+e.Name(), newCur+"/"+e.Name()); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(oldRoot, newRoot)
}

func (n *node) SetAttr(valid p9.SetAttrMask, attr p9.SetAttr) error {
	if n.srv.halted() {
		return linux.EACCES
	}
	ph := n.srv.currentPhase()
	rel := n.path()
	if n.canary {
		n.srv.emit("deny", ph, "setattr", rel, "canary setattr denied")
		return linux.EACCES
	}
	if n.srv.decider.Decide(ph, policy.OpSetAttr, rel) != policy.Allow {
		n.srv.emit("deny", ph, "setattr", rel, "setattr denied")
		return linux.EACCES
	}
	mutates := valid.Size || valid.Permissions || valid.ATime || valid.MTime
	if !mutates {
		return nil
	}
	if n.srv.cfg.Journal != nil {
		if err := n.srv.cfg.Journal.BeforeModify(rel); err != nil {
			return n.journalBeforeErr(ph, "setattr", rel, err)
		}
	}
	if valid.Size {
		if err := n.srv.cfg.Root.Truncate(rel, int64(attr.Size)); err != nil {
			return toErrno(err)
		}
	}
	if valid.Permissions {
		if err := n.srv.cfg.Root.Chmod(rel, os.FileMode(attr.Permissions&0o777)); err != nil {
			return toErrno(err)
		}
	}
	if valid.ATime || valid.MTime {
		var at, mt time.Time
		if valid.ATime {
			if valid.ATimeNotSystemTime {
				at = time.Unix(int64(attr.ATimeSeconds), int64(attr.ATimeNanoSeconds))
			} else {
				at = time.Now()
			}
		}
		if valid.MTime {
			if valid.MTimeNotSystemTime {
				mt = time.Unix(int64(attr.MTimeSeconds), int64(attr.MTimeNanoSeconds))
			} else {
				mt = time.Now()
			}
		}
		if err := n.srv.cfg.Root.Chtimes(rel, at, mt); err != nil {
			return toErrno(err)
		}
	}
	n.srv.emit("allow", ph, "setattr", rel, "")
	return nil
}

func (n *node) Readlink() (string, error) {
	if n.srv.halted() {
		return "", linux.EACCES
	}
	ph := n.srv.currentPhase()
	rel := n.path()
	if n.canary {
		return "", linux.EINVAL
	}
	if n.srv.decider.Decide(ph, policy.OpReadlink, rel) != policy.Allow {
		n.srv.emit("deny", ph, "readlink", rel, "readlink denied")
		return "", linux.EACCES
	}
	target, err := n.srv.cfg.Root.Readlink(rel)
	if err != nil {
		return "", toErrno(err)
	}
	return target, nil
}

func (n *node) Readdir(offset uint64, count uint32) (p9.Dirents, error) {
	if n.srv.halted() {
		return nil, linux.EACCES
	}
	if !n.isDir {
		return nil, linux.ENOTDIR
	}
	ph := n.srv.currentPhase()
	rel := n.path()
	if n.srv.decider.Decide(ph, policy.OpRead, rel) != policy.Allow {
		n.srv.emit("deny", ph, "readdir", rel, "readdir denied")
		return nil, linux.EACCES
	}

	n.dirMu.Lock()
	defer n.dirMu.Unlock()

	if offset == 0 || n.ents == nil {
		entries, err := n.srv.cfg.Root.ReadDir(rel)
		if err != nil {
			return nil, toErrno(err)
		}
		seen := make(map[string]struct{}, len(entries))
		ents := make([]p9.Dirent, 0, len(entries)+4)
		for _, e := range entries {
			name := e.Name()
			child, jerr := joinChild(rel, name)
			if jerr != nil {
				continue
			}
			v := n.srv.decider.Decide(ph, policy.OpLookup, child)
			if v == policy.Deny {
				continue
			}
			var qid p9.QID
			if v == policy.Canary {
				if e.IsDir() && !n.srv.isPlantedCanary(ph, child) {
					continue
				}
				qid = canaryQID(child)
			} else {
				info, ierr := e.Info()
				if ierr != nil {
					continue
				}
				qid = statToQID(info)
			}
			seen[name] = struct{}{}
			ents = append(ents, p9.Dirent{
				QID:    qid,
				Offset: uint64(len(ents) + 1),
				Type:   qid.Type,
				Name:   name,
			})
		}
		// Plant exact canaries whose parent directory is rel, even if absent on disk.
		for _, canaryPath := range n.srv.cfg.Permit.ExactCanaries(ph) {
			parent := path.Dir(canaryPath)
			if parent == "." {
				parent = ""
			}
			canonRel, cerr := policy.Canonical(rel)
			if cerr != nil || parent != canonRel {
				continue
			}
			base := path.Base(canaryPath)
			if _, ok := seen[base]; ok {
				continue
			}
			seen[base] = struct{}{}
			ents = append(ents, p9.Dirent{
				QID:    canaryQID(canaryPath),
				Offset: uint64(len(ents) + 1),
				Type:   p9.TypeRegular,
				Name:   base,
			})
		}
		n.ents = ents
	}

	if offset >= uint64(len(n.ents)) {
		return nil, nil
	}
	var out p9.Dirents
	var used uint32
	for i := int(offset); i < len(n.ents); i++ {
		cost := uint32(13 + 8 + 1 + 2 + len(n.ents[i].Name))
		if len(out) > 0 && used+cost > count {
			break
		}
		out = append(out, n.ents[i])
		used += cost
	}
	return out, nil
}

func (n *node) StatFS() (p9.FSStat, error) {
	return p9.FSStat{
		Type:            v9fsMagic,
		BlockSize:       syntheticDevBlk,
		Blocks:          1 << 20,
		BlocksFree:      1 << 19,
		BlocksAvailable: 1 << 19,
		Files:           1 << 20,
		FilesFree:       1 << 19,
		NameLength:      255,
	}, nil
}

func (n *node) Lock(_ int, _ p9.LockType, _ p9.LockFlags, _, _ uint64, _ string) (p9.LockStatus, error) {
	return p9.LockStatusOK, nil
}

func (n *node) FSync() error {
	if f := n.f.Load(); f != nil {
		return toErrno(f.Sync())
	}
	return nil
}

func (n *node) Close() error {
	var err error
	if f := n.f.Swap(nil); f != nil {
		err = f.Close()
	}
	if n.openSlot.Swap(false) {
		n.srv.releaseOpenFile()
	}
	if n.fidSlot.Swap(false) {
		n.srv.releaseFid()
	}
	return err
}
