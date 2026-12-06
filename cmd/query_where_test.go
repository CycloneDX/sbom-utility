// SPDX-License-Identifier: Apache-2.0
/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package cmd

import (
	"testing"

	"github.com/CycloneDX/sbom-utility/common"
)

// Issue 174: --where regexes were applied to encoding/gob bytes. A 76-byte
// string is prefixed with 0x4f, 0x0c, 0x00, 0x4c ('O' and 'L'), so '^...$'
// fails and [A-Z] matches the framing of an all-lowercase purl.
const issue174Purl = "pkg:golang/github.com/spf13/cobra@v1.7.0?goarch=amd64&goos=linux&type=module"

func newWhereFilters(t *testing.T, predicates ...string) []common.WhereFilter {
	t.Helper()
	filters, err := common.ParseWhereFilters(predicates)
	if err != nil {
		t.Fatalf("ParseWhereFilters(%q): %v", predicates, err)
	}
	if len(filters) != len(predicates) {
		t.Fatalf("ParseWhereFilters(%q): got %d filters", predicates, len(filters))
	}
	return filters
}

func issue174Components() []interface{} {
	return []interface{}{
		map[string]interface{}{
			"type":    "library",
			"name":    "github.com/spf13/cobra",
			"version": "v1.7.0",
			"purl":    issue174Purl,
		},
		map[string]interface{}{
			"type":    "library",
			"name":    "github.com/spf13/cobra-cli",
			"version": "v1.3.0",
			"purl":    "pkg:golang/github.com/spf13/cobra-cli@v1.3.0?goarch=amd64&goos=linux&type=module",
		},
	}
}

func TestWhereFilterMatchAnchoredRegex(t *testing.T) {
	if got := len(issue174Purl); got != 76 {
		t.Fatalf("purl fixture length = %d, want 76", got)
	}

	tests := []struct {
		name    string
		key     string
		value   interface{}
		pattern string
		want    bool
	}{
		{
			name:    "anchored name matches exact component",
			key:     "name",
			value:   "github.com/spf13/cobra",
			pattern: `^github\.com/spf13/cobra$`,
			want:    true,
		},
		{
			name:    "anchored name does not match longer component",
			key:     "name",
			value:   "github.com/spf13/cobra-cli",
			pattern: `^github\.com/spf13/cobra$`,
			want:    false,
		},
		{
			name:    "unanchored name still matches longer component",
			key:     "name",
			value:   "github.com/spf13/cobra-cli",
			pattern: `github\.com/spf13/cobra`,
			want:    true,
		},
		{
			name:    "character class does not match lowercase purl",
			key:     "purl",
			value:   issue174Purl,
			pattern: `[A-Z]`,
			want:    false,
		},
		{
			name:    "character class matches uppercase purl text",
			key:     "purl",
			value:   "pkg:golang/github.com/spf13/cobra@v1.7.0?Type=module",
			pattern: `[A-Z]`,
			want:    true,
		},
		{
			name:    "anchored single letter that gob framing also contains",
			key:     "name",
			value:   "O",
			pattern: `^O$`,
			want:    true,
		},
		{
			name:    "anchored letter does not match a different letter",
			key:     "name",
			value:   "x",
			pattern: `^O$`,
			want:    false,
		},
		{
			name:    "anchored bool",
			key:     "deprecated",
			value:   true,
			pattern: `^true$`,
			want:    true,
		},
		{
			name:    "anchored bool rejects the other value",
			key:     "deprecated",
			value:   false,
			pattern: `^true$`,
			want:    false,
		},
		{
			name:    "anchored json number",
			key:     "number-licenses",
			value:   float64(0),
			pattern: `^0$`,
			want:    true,
		},
		{
			name:    "anchored json number does not match a different number",
			key:     "number-licenses",
			value:   float64(10),
			pattern: `^0$`,
			want:    false,
		},
		{
			name:    "unanchored digit still matches inside a json number",
			key:     "number-licenses",
			value:   float64(10),
			pattern: `0`,
			want:    true,
		},
		{
			name:    "anchored int",
			key:     "number-licenses",
			value:   0,
			pattern: `^0$`,
			want:    true,
		},
		{
			name:    "nil matches an empty anchored pattern",
			key:     "description",
			value:   nil,
			pattern: `^$`,
			want:    true,
		},
		{
			name:    "slice element text still matches",
			key:     "aliases",
			value:   []interface{}{"Apache-2.0", "Apache"},
			pattern: `Apache`,
			want:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			filters := newWhereFilters(t, tc.key+"="+tc.pattern)
			match, err := whereFilterMatch(map[string]interface{}{tc.key: tc.value}, filters)
			if err != nil {
				t.Fatalf("whereFilterMatch: %v", err)
			}
			if match != tc.want {
				t.Fatalf("whereFilterMatch(%s=%v, %q) = %v, want %v", tc.key, tc.value, tc.pattern, match, tc.want)
			}
		})
	}
}

func TestWhereFilterMatchAnchoredFiltersAreCombined(t *testing.T) {
	filters := newWhereFilters(t,
		`name=^github\.com/spf13/cobra$`,
		`version=^v1\.7\.0$`,
	)

	match, err := whereFilterMatch(map[string]interface{}{
		"name":    "github.com/spf13/cobra",
		"version": "v1.7.0",
	}, filters)
	if err != nil {
		t.Fatal(err)
	}
	if !match {
		t.Fatal("expected both anchored filters to match")
	}

	match, err = whereFilterMatch(map[string]interface{}{
		"name":    "github.com/spf13/cobra",
		"version": "v1.3.0",
	}, filters)
	if err != nil {
		t.Fatal(err)
	}
	if match {
		t.Fatal("version anchor should reject v1.3.0")
	}
}

func TestWhereFilterMatchMissingKey(t *testing.T) {
	filters := newWhereFilters(t, `name=^github\.com/spf13/cobra$`)
	match, err := whereFilterMatch(map[string]interface{}{}, filters)
	if err == nil {
		t.Fatal("expected an error for a missing key")
	}
	if match {
		t.Fatal("missing key should not match")
	}
}

func TestSelectFieldsFromSliceAnchoredName(t *testing.T) {
	request, err := common.NewQueryRequestSelectFromWhere(
		"name,purl,type,version",
		"components",
		`name=^github\.com/spf13/cobra$`,
	)
	if err != nil {
		t.Fatal(err)
	}

	got, err := selectFieldsFromSlice(request, issue174Components())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1: %#v", len(got), got)
	}
	obj, ok := got[0].(map[string]interface{})
	if !ok {
		t.Fatalf("result type %T", got[0])
	}
	if obj["name"] != "github.com/spf13/cobra" {
		t.Fatalf("name = %v", obj["name"])
	}
}

func TestSelectFieldsFromSliceUppercaseClassMissesLowercasePurl(t *testing.T) {
	request, err := common.NewQueryRequestSelectFromWhere(
		"*",
		"components",
		`purl=[A-Z]`,
	)
	if err != nil {
		t.Fatal(err)
	}

	got, err := selectFieldsFromSlice(request, issue174Components())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("len = %d, want 0: %#v", len(got), got)
	}
}
