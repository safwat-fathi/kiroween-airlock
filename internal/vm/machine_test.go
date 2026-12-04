package vm

import "testing"

func TestValidateConfig(t *testing.T) {
	valid := Config{
		Kernel: "/tmp/Image",
		Initrd: "/tmp/initramfs.gz",
		CPUs:   2,
		MemMiB: 512,
	}
	if err := ValidateConfig(valid); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	cases := []struct {
		name string
		cfg  Config
	}{
		{"missing kernel", Config{Initrd: "/tmp/initramfs.gz", CPUs: 2, MemMiB: 512}},
		{"missing initrd", Config{Kernel: "/tmp/Image", CPUs: 2, MemMiB: 512}},
		{"zero cpus", Config{Kernel: "/tmp/Image", Initrd: "/tmp/initramfs.gz", CPUs: 0, MemMiB: 512}},
		{"low memory", Config{Kernel: "/tmp/Image", Initrd: "/tmp/initramfs.gz", CPUs: 2, MemMiB: 128}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateConfig(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
