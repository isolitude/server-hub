package proto

// ReleaseArtifact describes a single signed release binary or package.
type ReleaseArtifact struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ReleaseManifest is signed offline with minisign as manifest.json.sig.
type ReleaseManifest struct {
	Version     string            `json:"version"`
	PublishedAt string            `json:"published_at"`
	Artifacts   []ReleaseArtifact `json:"artifacts"`
}
