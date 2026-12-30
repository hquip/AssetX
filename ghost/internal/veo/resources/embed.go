package resources

import _ "embed"

//go:embed finger.yaml
var Fingerprints []byte

//go:embed directories.txt
var Directories string
