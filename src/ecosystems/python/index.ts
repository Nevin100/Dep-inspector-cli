/**
 * Python ecosystem (v2.4.0, plan doc §8). First non-JS ecosystem:
 * requirements.txt + Pipfile.lock parsing, OSV.dev vulnerability data.
 */

export {
  parseRequirementsTxt,
  parsePipfileLock,
  normalizePythonName,
  type PythonDependency,
} from "./parse.js";
export {
  queryOsvPython,
  severityFromCvss,
  type OsvVuln,
  type FetchFn,
} from "./osv.js";
export {
  detectPython,
  getPythonDependencies,
  type PythonProject,
} from "./adapter.js";
