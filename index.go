package main

import _ "embed"

// appJS is served at /app.js and used by the native LuCI page.
//
//go:embed app.js
var appJS []byte
