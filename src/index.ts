#!/usr/bin/env node

// Thin entry point. All CLI wiring lives in src/cli/ (the only place that
// prints help text or calls process.exit); all scanning lives in src/core/.
import "./cli/index.js";