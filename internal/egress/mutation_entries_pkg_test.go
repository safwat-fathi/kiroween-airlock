package egress

// init adds the register entries for requirement 23 to 28: the package cache.
// See mutation_register_test.go for the format and the rules.
func init() {
	secregEntries = append(secregEntries,
		secregEntry{
			ID:       "egress-pkg-method-is-get-or-head",
			Criteria: []string{"23.1"},
			Tests:    []string{"TestPkgAdmission", "TestPkgAdmissionOrder"},
			File:     secregPackage + "/pkgmatch.go",
			Old:      "\tcase http.MethodGet, http.MethodHead:\n",
			New:      "\tcase http.MethodGet, http.MethodHead, http.MethodPost:\n",
		},
		secregEntry{
			ID:       "egress-pkg-dot-segments-refused",
			Criteria: []string{"23.2"},
			Tests:    []string{"TestHasPkgDotSegment", "TestPkgAdmission"},
			File:     secregPackage + "/pkgmatch.go",
			Old:      "if seg == \".\" || seg == \"..\" {",
			New:      "if seg == \".\" {",
		},
		secregEntry{
			ID:       "egress-pkg-kind-must-be-known",
			Criteria: []string{"23.3"},
			Tests:    []string{"TestPkgUnknownKindWithARoute", "TestPkgAdmission"},
			File:     secregPackage + "/pkgmatch.go",
			Old:      "if pkgPatterns[kind] == nil {",
			New:      "if false {",
		},
		secregEntry{
			ID:       "egress-pkg-route-must-exist",
			Criteria: []string{"23.3"},
			Tests:    []string{"TestPkgAdmission", "TestPkgRoutePrefixIsExact"},
			File:     secregPackage + "/pkgmatch.go",
			Old:      "\tif !found {\n",
			New:      "\tif !found && false {\n",
		},
		secregEntry{
			ID:       "egress-pkg-query-refused",
			Criteria: []string{"23.4"},
			Tests:    []string{"TestPkgAdmission", "TestPkgAdmissionOrder"},
			File:     secregPackage + "/pkgmatch.go",
			Old:      "if rawQuery != \"\" {",
			New:      "if rawQuery == \"x\" {",
		},
		secregEntry{
			ID:       "egress-pkg-path-shape",
			Criteria: []string{"23.5"},
			Tests:    []string{"TestPkgMatchTable", "TestPkgAdmission"},
			File:     secregPackage + "/pkgmatch.go",
			Old:      "const segment = `[A-Za-z0-9._~@+-]+`",
			New:      "const segment = `[A-Za-z0-9._~@+/-]+`",
		},
		secregEntry{
			ID:       "egress-pkg-registry-request-headers",
			Criteria: []string{"23.7"},
			Tests:    []string{"TestPkgUpstreamRequest", "TestProp41PkgRegistryHeaders"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "\t\tout.Header.Set(\"Accept-Encoding\", \"identity\")\n",
			New: "\t\tout.Header = r.Header.Clone()\n" +
				"\t\tout.Header.Set(\"Accept-Encoding\", \"identity\")\n",
		},
		secregEntry{
			ID:       "egress-pkg-upstream-host",
			Criteria: []string{"24.3"},
			Tests:    []string{"TestPkgUpstreamRequest", "TestPkgUpstreamPath"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "text := \"https://\" + base.Host +",
			New:      "text := \"https://other.example\" +",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-only-for-github-kinds",
			Criteria: []string{"24.4"},
			Tests:    []string{"TestPkgRedirectOfOtherKinds"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "if req.kind != pkgKindGHZip && req.kind != pkgKindGHCodeload {",
			New:      "if req.kind != pkgKindGHZip && req.kind != pkgKindGHCodeload && req.kind != pkgKindNPM {",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-host",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "asciiLower(next.Hostname()) != githubRedirectHost,",
			New:      "!strings.HasSuffix(asciiLower(next.Hostname()), \"github.com\"),",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-scheme",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "case next.Scheme != \"https\",",
			New:      "case next.Scheme == \"\",",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-port",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "next.Port() != \"\" && next.Port() != \"443\",",
			New:      "next.Port() != \"\" && next.Port() == \"\",",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-user-information",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "\t\tnext.User != nil,\n",
			New:      "\t\tfalse,\n",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-needs-a-route",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirectNeedsARoute", "TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "\t\t!p.codeload,\n",
			New:      "\t\tfalse,\n",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-path-shape",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "\t\t!hasRoot || !matches,\n",
			New:      "\t\t!hasRoot || (!matches && !hasRoot),\n",
		},
		secregEntry{
			ID:       "egress-pkg-redirect-hop-limit",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestPkgGitHubRedirectChain", "TestPkgGitHubRedirects"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "hops >= redirectHopLimit:",
			New:      "hops >= redirectHopLimit+5:",
		},
		secregEntry{
			ID:       "egress-pkg-metadata-size-cap",
			Criteria: []string{"26.2"},
			Tests:    []string{"TestPkgMetadataSizeCap"},
			File:     secregPackage + "/pkgproxy.go",
			Old:      "if int64(len(body)) > maxPkgMetaBytes {",
			New:      "if int64(len(body)) > maxPkgMetaBytes*2 {",
		},
		secregEntry{
			ID:       "egress-pkg-rewrite-prefers-the-longest-match",
			Criteria: []string{"26.3"},
			Tests:    []string{"TestRewriteRules", "TestRewriteMeta"},
			File:     secregPackage + "/pkgrewrite.go",
			Old:      "return len(rw.rules[i].match) > len(rw.rules[j].match)",
			New:      "return len(rw.rules[i].match) < len(rw.rules[j].match)",
		},
		secregEntry{
			ID:       "egress-pkg-rewrite-escaped-form",
			Criteria: []string{"26.3"},
			Tests:    []string{"TestRewriteRules", "TestRewriteMeta"},
			File:     secregPackage + "/pkgrewrite.go",
			Old:      "\t\tadd(strings.ReplaceAll(up, \"/\", `\\/`), strings.ReplaceAll(to, \"/\", `\\/`))\n",
			New:      "",
		},
		secregEntry{
			ID:       "egress-pkg-artifact-announced-size-cap",
			Criteria: []string{"27.2"},
			Tests:    []string{"TestPkgArtifactSizeCap"},
			File:     secregPackage + "/pkgstream.go",
			Old:      "announced <= maxPkgCacheBytes",
			New:      "announced <= maxPkgCacheBytes*2",
		},
		secregEntry{
			ID:       "egress-pkg-artifact-grown-size-cap",
			Criteria: []string{"27.2"},
			Tests:    []string{"TestPkgArtifactSizeCap"},
			File:     secregPackage + "/pkgstream.go",
			Old:      "if total > maxPkgCacheBytes {",
			New:      "if total > maxPkgCacheBytes*2 {",
		},
		secregEntry{
			ID:       "egress-pkg-truncated-body-is-not-stored",
			Criteria: []string{"27.3"},
			Tests:    []string{"TestPkgArtifactTruncated"},
			File:     secregPackage + "/pkgstream.go",
			Old:      "if readErr == io.EOF {",
			New:      "if readErr == io.EOF || readErr != nil {",
		},
		secregEntry{
			ID:       "egress-pkg-truncated-body-deletes-the-temporary-file",
			Criteria: []string{"27.3"},
			Tests:    []string{"TestPkgArtifactTruncated"},
			File:     secregPackage + "/pkgstream.go",
			Old: "\t\tif store != nil {\n" +
				"\t\t\tstore.abort()\n" +
				"\t\t}\n" +
				"\t\tpanic(http.ErrAbortHandler)\n",
			New: "\t\tpanic(http.ErrAbortHandler)\n",
		},
		secregEntry{
			ID:       "egress-pkg-invalid-entry-is-removed",
			Criteria: []string{"28.4"},
			Tests:    []string{"TestPkgStoreValidity", "TestPkgArtifactInvalidEntryIsRefetched"},
			File:     secregPackage + "/pkgstore.go",
			Old:      "\ts.removeEntry(key)\n",
			New:      "",
		},
		secregEntry{
			ID:       "egress-pkg-entry-size-must-match",
			Criteria: []string{"28.4"},
			Tests:    []string{"TestPkgStoreValidity", "TestPkgArtifactInvalidEntryIsRefetched"},
			File:     secregPackage + "/pkgstore.go",
			Old:      "|| statErr != nil || st.Size() != meta.Size {",
			New:      "|| statErr != nil || st == nil {",
		},
		secregEntry{
			ID:       "egress-pkg-eviction-target",
			Criteria: []string{"28.5"},
			Tests:    []string{"TestPlanEviction", "TestPkgStoreEvictsOnCommit"},
			File:     secregPackage + "/pkgstore.go",
			Old:      "\ttarget := evictTarget(max)\n",
			New:      "\ttarget := max\n",
		},
		secregEntry{
			ID:       "egress-pkg-eviction-oldest-first",
			Criteria: []string{"28.5"},
			Tests:    []string{"TestPlanEviction", "TestPkgStoreEvictsOnCommit"},
			File:     secregPackage + "/pkgstore.go",
			Old:      "return a.meta.mtime.Before(b.meta.mtime)",
			New:      "return a.meta.mtime.After(b.meta.mtime)",
		},
		secregEntry{
			ID:       "egress-pkg-eviction-key-order",
			Criteria: []string{"28.5"},
			Tests:    []string{"TestPlanEviction"},
			File:     secregPackage + "/pkgstore.go",
			Old:      "\t\treturn a.key < b.key\n",
			New:      "\t\treturn a.key > b.key\n",
		},
		secregEntry{
			ID:       "egress-pkg-eviction-removes-meta-first",
			Criteria: []string{"28.5"},
			Tests:    []string{"TestPlanEviction"},
			File:     secregPackage + "/pkgstore.go",
			Old: "\t\tif e.meta != nil {\n" +
				"\t\t\tplan = append(plan, e.meta.name)\n" +
				"\t\t\ttotal -= e.meta.size\n" +
				"\t\t}\n" +
				"\t\tif e.bin != nil {\n" +
				"\t\t\tplan = append(plan, e.bin.name)\n" +
				"\t\t\ttotal -= e.bin.size\n" +
				"\t\t}\n",
			New: "\t\tif e.bin != nil {\n" +
				"\t\t\tplan = append(plan, e.bin.name)\n" +
				"\t\t\ttotal -= e.bin.size\n" +
				"\t\t}\n" +
				"\t\tif e.meta != nil {\n" +
				"\t\t\tplan = append(plan, e.meta.name)\n" +
				"\t\t\ttotal -= e.meta.size\n" +
				"\t\t}\n",
		},
		secregEntry{
			ID:       "egress-pkg-eviction-threshold",
			Criteria: []string{"28.5"},
			Tests:    []string{"TestPlanEviction", "TestPkgStoreEvictsOnCommit"},
			File:     secregPackage + "/pkgstore.go",
			Old: "\tif total <= max {\n" +
				"\t\treturn nil\n",
			New: "\tif total <= max*2 {\n" +
				"\t\treturn nil\n",
		},
	)
}
