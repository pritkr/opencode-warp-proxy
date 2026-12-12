package plugin

import _ "embed"

// TriggerJS is the embedded OpenCode v2 plugin for quota-header rotation,
// WARP daemon rotation, and automatic session resume.
//
//go:embed trigger.js
var TriggerJS []byte
