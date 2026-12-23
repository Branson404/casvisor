// Copyright 2026 The casbin Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"slices"
	"testing"
)

func TestGetAssetChangesSecrets(t *testing.T) {
	old := &Asset{Name: "a", Password: "p", PrivateKey: "k", ElevationPassword: "e"}

	same := *old
	if got := getAssetChanges(old, &same); len(got) != 0 {
		t.Errorf("getAssetChanges of an unchanged asset = %v, want none", got)
	}

	tests := []struct {
		name   string
		change func(*Asset)
		want   string
	}{
		{"password", func(a *Asset) { a.Password = "new" }, "password"},
		{"privateKey", func(a *Asset) { a.PrivateKey = "new" }, "privateKey"},
		{"elevationPassword", func(a *Asset) { a.ElevationPassword = "new" }, "elevationPassword"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			asset := *old
			tt.change(&asset)
			got := getAssetChanges(old, &asset)
			if !slices.Equal(got, []string{tt.want}) {
				t.Errorf("getAssetChanges = %v, want [%s]", got, tt.want)
			}
		})
	}
}
