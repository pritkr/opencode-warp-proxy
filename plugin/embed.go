package plugin

import _ "embed"

// TriggerJS is the embedded OpenCode v2 plugin for per-session proxy routing
// and bounded recovery from transient transport failures.
//
//go:embed trigger.js
var TriggerJS []byte
