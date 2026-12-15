package guard

import (
	"testing"
)

func TestCanonicalizeJSON_RFC8785Vectors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "key ordering and number normalization",
			in:   `{ "b": 1.000, "a": 0.0, "c": -0, "arr": [1e21, 1e-7, true, null, "hi\u000a"] }`,
			want: `{"a":0,"arr":[1e+21,1e-7,true,null,"hi\n"],"b":1,"c":0}`,
		},
		{
			name: "UTF-16 surrogate vs BMP key order per RFC 8785",
			in:   `{"\uE000":1,"\uD83D\uDE00":2}`,
			want: "{\"😀\":2,\"\uE000\":1}",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalizeJSON([]byte(tc.in))
			if err != nil {
				t.Fatalf("CanonicalizeJSON error: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", string(got), tc.want)
			}
		})
	}
}
