// Cross-file import-graph index for Solidity (round 188, F-01).
//
// A file index answers one question for the value-flow analysis:
// WHERE does a function live — in which file, in which contract —
// so a call can be traced into a body that is not in the current
// file. It is built from REAL import statements, parsed with the
// repo's own tokenizer (`sol-parser.js` exports `tokenize`), and
// from relative-path resolution against the importing file — never
// by guessing a file name from a contract name.
//
// The index is an IN-PROCESS object: it holds Maps and function
// references, so it does NOT survive the JSON round-trip in
// `runDetector` (see `detector.js`) and cannot be carried in a CLI
// record as a live object. What a record CAN carry is the
// index's raw material — `record.files: [{ filename, content }]`
// (round 190, F-01 record-schema decision) — and a detector
// rebuilds the live index from it on every scan via
// `fileIndexFromRecord` (see the bottom of this file). A
// direct in-process caller may still pass a live index as
// `record.fileIndex`. Without either, a detector analyzes
// exactly one file, exactly as before. A caller that builds
// an index from a directory tree must index the files that
// can actually resolve each other — the index never reads
// the disk itself.
//
// Soundness rules (all pinned by tests):
//   - an import path that cannot be resolved to an indexed file
//     resolves to null — the caller reports TAINTED, never a guess.
//   - a symbol defined in more than one indexed file is ambiguous
//     and resolves to null, UNLESS the importing file's own import
//     statements select exactly one definition (named imports and
//     the importing file itself win over a global search).
//   - a library `using for` call resolves only when exactly one
//     imported library defines the method with a first parameter
//     whose struct type matches the receiver's type (last-segment
//     comparison); an unresolvable import that could hide a second
//     match makes the resolution fail.
//   - `@scope/...` (remapping) imports resolve only when the
//     caller supplies `remappings`; otherwise they are
//     unresolvable and fail closed.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { tokenize } = require('./sol-parser.js');

// The last segment of a (possibly qualified) type text:
// `ExitBookLib.State` -> `State`, `State` -> `State`,
// `uint256[]` -> `uint256` (array suffixes stripped).
function lastSegment(typeText) {
  if (typeof typeText !== 'string' || typeText === '') return '';
  const noArray = typeText.replace(/(\[\])*$/, '');
  const parts = noArray.split('.');
  return parts[parts.length - 1];
}

// Normalize a posix-style path: collapse `.` segments and resolve
// `..` lexically (no disk access — the index is an in-memory map).
// A leading `./` is stripped; `..` past the root stays as `..`.
function normalizePosix(path) {
  const out = [];
  for (const part of String(path).split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      if (out.length > 0 && out[out.length - 1] !== '..') out.pop();
      else out.push('..');
      continue;
    }
    out.push(part);
  }
  return out.join('/');
}

function dirnamePosix(path) {
  const idx = String(path).lastIndexOf('/');
  return idx === -1 ? '' : String(path).slice(0, idx);
}

// Scan a source for import statements with the real tokenizer.
// Returns [{ path, symbols, namespace, sideEffect }] in source
// order, where `symbols` is the list of imported names for a
// named import (`import {A, B} from "..."`), `namespace` the
// alias for `import * as NS from "..."` / `import "..." as NS`,
// and `sideEffect` true for a bare `import "...";` (which brings
// every global symbol of the target file into scope). A symbol
// imported `as` an alias is recorded under its IMPORTED name
// (the alias is local to the importing file and is not a symbol
// the target file defines).
function scanImports(source) {
  const tokens = tokenize(source);
  const imports = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (token.type !== 'name' || token.value !== 'import') continue;
    let path = null;
    const symbols = [];
    let namespace = null;
    let inBraces = false;
    let skipNextName = false;
    let j = i + 1;
    for (; j < tokens.length; j += 1) {
      const t = tokens[j];
      if (t.type === 'punct' && t.value === ';') break;
      if (t.type === 'string') {
        // Exactly one string token per import statement: the path.
        path = t.value;
        continue;
      }
      if (t.type === 'punct' && t.value === '{') { inBraces = true; continue; }
      if (t.type === 'punct' && t.value === '}') { inBraces = false; continue; }
      if (t.type !== 'name') continue;
      if (t.value === 'from') continue;
      if (t.value === 'as') { skipNextName = true; continue; }
      if (skipNextName) {
        // The name after `as` is a local alias — or, outside
        // braces, the namespace alias (`import * as NS`,
        // `import "..." as NS`).
        if (!inBraces) namespace = t.value;
        skipNextName = false;
        continue;
      }
      if (inBraces) symbols.push(t.value);
    }
    i = j;
    if (path === null) continue;
    imports.push({
      path,
      symbols: symbols.length > 0 ? symbols : null,
      namespace,
      sideEffect: symbols.length === 0 && namespace === null,
    });
  }
  return imports;
}

// Resolve an import path against the importing file. Relative
// paths (`./`, `../`) resolve against the importing file's
// directory; absolute paths (`/...`) are taken as index-rooted;
// a bare path (`src/...`, the foundry project-root style) is
// tried verbatim against the indexed file keys — an exact
// match, never a guess; anything else (a remapping such as
// `@scope/...`) resolves only through the caller-supplied
// remappings ([prefix, replacement] pairs, first match wins)
// and is otherwise unresolvable (null).
function resolveImportPath(fromFile, importPath, remappings) {
  if (typeof importPath !== 'string' || importPath === '') return null;
  if (importPath.startsWith('./') || importPath.startsWith('../')) {
    const base = dirnamePosix(fromFile);
    return normalizePosix(base === '' ? importPath : `${base}/${importPath}`);
  }
  if (importPath.startsWith('/')) return normalizePosix(importPath);
  if (importPath.startsWith('@')) {
    for (const [prefix, replacement] of remappings || []) {
      if (importPath.startsWith(prefix)) {
        return normalizePosix(replacement + importPath.slice(prefix.length));
      }
    }
    return null;
  }
  return normalizePosix(importPath);
}

// One contract / library / interface record.
function contractRecord(name, kind, bases, functions, stateVars, file, modifiers) {
  return {
    name,
    kind,
    bases: [...(bases || [])],
    functionsByName: new Map((functions || []).map((fn) => [fn.name, fn])),
    // Every function node, overloads included (round
    // 257): functionsByName collapses overloads to the
    // last definition, so a consumer proving a fact
    // from a callee body (the parallel-array-length
    // cross-file check helper) needs the full list to
    // fail closed when name + arity is ambiguous.
    functions: [...(functions || [])],
    // Modifier definitions by name (round 202): the
    // unchecked-ERC20 detector's revert proof must enter
    // the modifiers on a token's transfer implementation
    // (a modifier that never reaches `_`, or reaches it
    // only conditionally, can make the call return the
    // default false without running the body).
    modifiersByName: new Map((modifiers || []).map((mod) => [mod.name, mod])),
    stateVars: new Set((stateVars || []).map((v) => v.name)),
    // The state-variable nodes themselves (with `typeText`),
    // kept for consumers that need more than names — the
    // unprotected-initializer detector's one-shot flag guard
    // reads `typeText === 'bool'` off them.
    stateVarNodes: [...(stateVars || [])],
    stateVarTypes: new Map(
      (stateVars || []).map((v) => [v.name, v.typeText || '']),
    ),
    file,
  };
}

// The uniform callee shape every resolver returns: everything a
// trace needs to enter the callee's body, whatever file or
// contract it lives in. `record` is the contract record for a
// method (null for a free function); `via` names the resolution
// path for provenance.
function calleeShape(fn, record, file, via) {
  return {
    fn,
    record: record || null,
    functionsByName: record ? record.functionsByName : null,
    stateVars: record ? record.stateVars : new Set(),
    stateVarTypes: record ? record.stateVarTypes : new Map(),
    file,
    contractName: record ? record.name : null,
    via,
  };
}

// Build an index over [{ file, content }]. Files that fail to
// parse are recorded in `errors` and skipped — resolution to
// them returns null. File keys are normalized posix paths.
function buildFileIndex(files, options) {
  const remappings = (options && options.remappings) || [];
  const byFile = new Map();
  const errors = [];
  for (const entry of files || []) {
    if (!entry || typeof entry.file !== 'string' || typeof entry.content !== 'string') {
      errors.push({ file: entry && entry.file, error: 'index entry must be { file, content } strings' });
      continue;
    }
    const file = normalizePosix(entry.file);
    const imports = scanImports(entry.content);
    const record = {
      file,
      imports,
      contractsByName: new Map(),
      structsByName: new Map(),
      freeFunctions: new Map(),
      // File-level `constant` declarations by name (round
      // 200): `uint256 constant DEFAULT_EB_PER_VALIDATOR =
      // 32 ether;` at the top of SSVCoreTypes.sol, imported
      // by the files that divide by `1 ether`. Only the
      // `constant` qualifier is indexed — a file-level
      // variable without it is not a proven value. The
      // rounding detector's constant folder resolves these
      // through resolveFileConstant below.
      fileConstants: new Map(),
      importsResolved: true,
      unresolvedImports: [],
      parseError: null,
    };
    try {
      const ast = parseSolidity(entry.content);
      for (const node of ast.body || []) {
        if (node.type === 'ContractDefinition') {
          record.contractsByName.set(node.name, contractRecord(
            node.name, node.kind, node.bases, node.functions, node.stateVars, file,
            node.modifiers,
          ));
          for (const struct of node.structs || []) {
            if (struct && struct.name) record.structsByName.set(struct.name, struct);
          }
        } else if (node.type === 'FunctionDefinition') {
          record.freeFunctions.set(node.name, node);
        } else if (node.type === 'StructDefinition') {
          if (node.name) record.structsByName.set(node.name, node);
        } else if (node.type === 'StateVariableDeclaration'
          && (node.qualifiers || []).includes('constant')) {
          record.fileConstants.set(node.name, node);
        }
      }
    } catch (error) {
      record.parseError = error instanceof Error ? error.message : String(error);
      errors.push({ file, error: record.parseError });
    }
    byFile.set(file, record);
  }
  // Resolve each import against the indexed files (second pass,
  // so import order and forward references do not matter).
  for (const record of byFile.values()) {
    for (const imp of record.imports) {
      const resolved = resolveImportPath(record.file, imp.path, remappings);
      imp.resolvedFile = resolved !== null && byFile.has(resolved) ? resolved : null;
      if (imp.resolvedFile === null) {
        record.importsResolved = false;
        record.unresolvedImports.push(imp.path);
      }
    }
  }
  // Global contract-name index for the ambiguity check.
  const byContractName = new Map();
  for (const record of byFile.values()) {
    for (const name of record.contractsByName.keys()) {
      if (!byContractName.has(name)) byContractName.set(name, []);
      byContractName.get(name).push(record.file);
    }
  }

  function getContract(file, contractName) {
    if (typeof file !== 'string' || typeof contractName !== 'string') return null;
    const record = byFile.get(normalizePosix(file));
    if (!record) return null;
    return record.contractsByName.get(contractName) || null;
  }

  // Resolve a contract/library/interface name as visible from
  // `fromFile`: the file itself first, then its imports in source
  // order. Returns { file, contract } | null. Null on ambiguity
  // (two files defining the name both in scope) and when an import
  // that could bring the symbol is unresolvable — the found
  // definition might not be the only one. Precedence follows
  // the language: a NAMED import (`import {Lib} from ...`)
  // selects its symbol explicitly, so it wins over a
  // side-effect import — in compiling code the two cannot
  // both define the same name (that is an ambiguity error),
  // so an unresolvable side-effect import cannot hide a
  // second definition behind a named one. A side-effect
  // import (`import "...";`) brings every global symbol, so
  // an unresolvable one vetoes resolution when no named
  // import selects the symbol.
  // Resolve a struct name as visible from `fromFile`:
  // the file itself first (a file-level struct, or one
  // defined inside a contract in the file), then its
  // imports in source order. Same selection rules as
  // resolveSymbol (named imports win; an unresolvable
  // side-effect import vetoes; ambiguity resolves to
  // null). Returns { file, struct } | null, where
  // `struct` is the StructDefinition node ({ name,
  // members: [{ name, type }] }).
  function resolveStruct(fromFile, structName) {
    if (typeof fromFile !== 'string' || typeof structName !== 'string') return null;
    const from = byFile.get(normalizePosix(fromFile));
    if (!from) return null;
    if (from.structsByName.has(structName)) {
      return { file: from.file, struct: from.structsByName.get(structName) };
    }
    const named = [];
    for (const imp of from.imports) {
      if (!imp.symbols || !imp.symbols.includes(structName)) continue;
      if (imp.resolvedFile === null) return null;
      const target = byFile.get(imp.resolvedFile);
      if (target && target.structsByName.has(structName)) named.push(target);
    }
    const uniqueNamed = [...new Map(named.map((t) => [t.file, t])).values()];
    if (uniqueNamed.length === 1) {
      return { file: uniqueNamed[0].file, struct: uniqueNamed[0].structsByName.get(structName) };
    }
    if (uniqueNamed.length > 1) return null;
    const sideEffect = [];
    for (const imp of from.imports) {
      if (!imp.sideEffect) continue;
      if (imp.resolvedFile === null) return null;
      const target = byFile.get(imp.resolvedFile);
      if (target && target.structsByName.has(structName)) sideEffect.push(target);
    }
    const uniqueSide = [...new Map(sideEffect.map((t) => [t.file, t])).values()];
    return uniqueSide.length === 1
      ? { file: uniqueSide[0].file, struct: uniqueSide[0].structsByName.get(structName) }
      : null;
  }

  // Resolve a file-level `constant` name as visible from
  // `fromFile` (round 200): the file itself first, then its
  // imports in source order. Same selection rules as
  // resolveStruct (named imports win; an unresolvable
  // side-effect import vetoes; ambiguity resolves to
  // null). Returns { file, declaration } | null, where
  // `declaration` is the StateVariableDeclaration node
  // (its `initialValue` is the constant's initializer
  // expression, in the DEFINING file's scope — a caller
  // folding it must resolve further names from `file`).
  function resolveFileConstant(fromFile, constantName) {
    if (typeof fromFile !== 'string' || typeof constantName !== 'string') return null;
    const from = byFile.get(normalizePosix(fromFile));
    if (!from) return null;
    if (from.fileConstants.has(constantName)) {
      return { file: from.file, declaration: from.fileConstants.get(constantName) };
    }
    const named = [];
    for (const imp of from.imports) {
      if (!imp.symbols || !imp.symbols.includes(constantName)) continue;
      if (imp.resolvedFile === null) return null;
      const target = byFile.get(imp.resolvedFile);
      if (target && target.fileConstants.has(constantName)) named.push(target);
    }
    const uniqueNamed = [...new Map(named.map((t) => [t.file, t])).values()];
    if (uniqueNamed.length === 1) {
      return { file: uniqueNamed[0].file, declaration: uniqueNamed[0].fileConstants.get(constantName) };
    }
    if (uniqueNamed.length > 1) return null;
    const sideEffect = [];
    for (const imp of from.imports) {
      if (!imp.sideEffect) continue;
      if (imp.resolvedFile === null) return null;
      const target = byFile.get(imp.resolvedFile);
      if (target && target.fileConstants.has(constantName)) sideEffect.push(target);
    }
    const uniqueSide = [...new Map(sideEffect.map((t) => [t.file, t])).values()];
    return uniqueSide.length === 1
      ? { file: uniqueSide[0].file, declaration: uniqueSide[0].fileConstants.get(constantName) }
      : null;
  }

  function resolveSymbol(fromFile, symbolName) {
    if (typeof fromFile !== 'string' || typeof symbolName !== 'string') return null;
    const from = byFile.get(normalizePosix(fromFile));
    if (!from) return null;
    if (from.contractsByName.has(symbolName)) {
      return { file: from.file, contract: from.contractsByName.get(symbolName) };
    }
    // Named imports first: the listed symbols are selected.
    const named = [];
    for (const imp of from.imports) {
      if (!imp.symbols || !imp.symbols.includes(symbolName)) continue;
      if (imp.resolvedFile === null) return null;
      const target = byFile.get(imp.resolvedFile);
      if (target && target.contractsByName.has(symbolName)) named.push(target);
    }
    const uniqueNamed = [...new Map(named.map((t) => [t.file, t])).values()];
    if (uniqueNamed.length === 1) {
      return { file: uniqueNamed[0].file, contract: uniqueNamed[0].contractsByName.get(symbolName) };
    }
    if (uniqueNamed.length > 1) return null;
    // No named import selects it: side-effect imports bring
    // every global symbol, so an unresolvable one vetoes.
    const sideEffect = [];
    for (const imp of from.imports) {
      if (!imp.sideEffect) continue;
      if (imp.resolvedFile === null) return null;
      const target = byFile.get(imp.resolvedFile);
      if (target && target.contractsByName.has(symbolName)) sideEffect.push(target);
    }
    const uniqueSide = [...new Map(sideEffect.map((t) => [t.file, t])).values()];
    return uniqueSide.length === 1
      ? { file: uniqueSide[0].file, contract: uniqueSide[0].contractsByName.get(symbolName) }
      : null;
  }

  const index = {
    files: byFile,
    errors,
    // Resolve an import path as written in `fromFile` to the
    // target file's contracts. Returns null when the path does
    // not resolve to an indexed file. The returned object always
    // carries `contractsByName` (Map) and `file`; when the target
    // file defines exactly one contract it also carries
    // that contract's `functionsByName`, `stateVars`,
    // `stateVarTypes`, and `contractName`, for the single-contract
    // files the value-flow analysis usually resolves.
    resolveImport(fromFile, importPath) {
      if (typeof fromFile !== 'string' || typeof importPath !== 'string') return null;
      const from = byFile.get(normalizePosix(fromFile));
      if (!from) return null;
      const resolved = resolveImportPath(from.file, importPath, remappings);
      if (resolved === null) return null;
      const target = byFile.get(resolved);
      if (!target) return null;
      const out = { contractsByName: target.contractsByName, file: target.file };
      if (target.contractsByName.size === 1) {
        const [record] = target.contractsByName.values();
        out.functionsByName = record.functionsByName;
        out.stateVars = record.stateVars;
        out.stateVarTypes = record.stateVarTypes;
        out.contractName = record.name;
      }
      return out;
    },
    // One contract record by (file, name), or null.
    getContract,
    // Every contract in every indexed file, in index
    // order: [{ file, contractName, kind, functionsByName,
    // stateVars, stateVarTypes, bases }]. A read-only
    // enumeration for whole-index scans — the fresh-key
    // rule (round 190, F-01) uses it to prove a counter
    // is only ever incremented, anywhere in the indexed
    // file set. The returned records are the index's own
    // (shared references); callers must not mutate them.
    allContracts() {
      const out = [];
      for (const record of byFile.values()) {
        for (const contract of record.contractsByName.values()) {
          out.push({
            file: record.file,
            contractName: contract.name,
            kind: contract.kind,
            functionsByName: contract.functionsByName,
            modifiersByName: contract.modifiersByName,
            stateVars: contract.stateVars,
            stateVarTypes: contract.stateVarTypes,
            bases: contract.bases,
          });
        }
      }
      return out;
    },
    // A base contract by name. With `fromFile`, the importing
    // file's own imports select the definition (so a v9 file and
    // an anchor copy of the same contract do not collide);
    // without it, the name must be defined in exactly one
    // indexed file. Returns the record shaped as
    // { functionsByName, stateVars, stateVarTypes, bases, file,
    // contractName, kind } | null.
    getBaseContract(contractName, fromFile) {
      if (typeof contractName !== 'string') return null;
      if (typeof fromFile === 'string') {
        const resolved = resolveSymbol(fromFile, contractName);
        if (resolved) {
          return {
            functionsByName: resolved.contract.functionsByName,
            modifiersByName: resolved.contract.modifiersByName,
            stateVars: resolved.contract.stateVars,
            stateVarTypes: resolved.contract.stateVarTypes,
            stateVarNodes: resolved.contract.stateVarNodes,
            bases: resolved.contract.bases,
            file: resolved.file,
            contractName: resolved.contract.name,
            kind: resolved.contract.kind,
          };
        }
        return null;
      }
      const files = byContractName.get(contractName) || [];
      if (files.length !== 1) return null;
      const record = byFile.get(files[0]).contractsByName.get(contractName);
      return {
        functionsByName: record.functionsByName,
        modifiersByName: record.modifiersByName,
        stateVars: record.stateVars,
        stateVarTypes: record.stateVarTypes,
        stateVarNodes: record.stateVarNodes,
        bases: record.bases,
        file: record.file,
        contractName: record.name,
        kind: record.kind,
      };
    },
    resolveSymbol,
    // A struct definition by name as visible from
    // `fromFile` ({ file, struct } | null) — see
    // resolveStruct above. Used by the hash-commitment
    // rule to verify a keccak256 covers a whole struct.
    resolveStruct,
    // A file-level `constant` declaration by name as visible
    // from `fromFile` ({ file, declaration } | null) — see
    // resolveFileConstant above. Used by the rounding
    // detector's constant folder (round 200).
    resolveFileConstant,
    // Import paths of `fromFile` in source order ([] when the
    // file is not indexed).
    listImports(fromFile) {
      const record = typeof fromFile === 'string' ? byFile.get(normalizePosix(fromFile)) : null;
      return record ? record.imports.map((imp) => imp.path) : [];
    },
    // Resolve a `super.foo()` call from (file, contractName):
    // the base contracts in linearization order — the current
    // contract's bases, most-derived first, which is reverse
    // declaration order (`is A, B` linearizes C, B, A) — first
    // base defining `functionName` with a body wins. `bases`
    // may be passed directly (a detector holding the contract
    // node); otherwise it is read from the index. Returns the
    // uniform callee shape, or null.
    resolveSuperFunction(file, contractName, functionName, bases) {
      if (typeof file !== 'string' || typeof contractName !== 'string'
        || typeof functionName !== 'string') return null;
      const own = getContract(file, contractName);
      const baseNames = bases || (own ? own.bases : null) || [];
      for (let i = baseNames.length - 1; i >= 0; i -= 1) {
        const baseName = baseNames[i];
        let record = getContract(file, baseName);
        if (!record) {
          const resolved = resolveSymbol(file, baseName);
          record = resolved ? resolved.contract : null;
        }
        if (!record) continue;
        const fn = record.functionsByName.get(functionName);
        if (fn && fn.body) return calleeShape(fn, record, record.file, 'super');
      }
      return null;
    },
    // Resolve a bare `foo()` call from (file, contractName),
    // with `rootContract` ({ file, contractName }) the
    // most-derived contract for virtual dispatch: the root's own
    // definition wins first (an override), then the current
    // contract's bases in linearization order, then a free
    // function in a file the current file imports. Returns the
    // uniform callee shape, or null.
    resolveBareCall(file, contractName, functionName, rootContract, bases) {
      if (typeof file !== 'string' || typeof functionName !== 'string') return null;
      if (rootContract && typeof rootContract.contractName === 'string'
        && rootContract.contractName !== contractName) {
        const root = getContract(rootContract.file, rootContract.contractName)
          || (resolveSymbol(rootContract.file, rootContract.contractName) || {}).contract
          || null;
        if (root) {
          const fn = root.functionsByName.get(functionName);
          if (fn && fn.body) return calleeShape(fn, root, root.file, 'override');
        }
      }
      const own = typeof contractName === 'string' ? getContract(file, contractName) : null;
      const baseNames = bases || (own ? own.bases : null) || [];
      for (let i = baseNames.length - 1; i >= 0; i -= 1) {
        const baseName = baseNames[i];
        let record = getContract(file, baseName);
        if (!record) {
          const resolved = resolveSymbol(file, baseName);
          record = resolved ? resolved.contract : null;
        }
        if (!record) continue;
        const fn = record.functionsByName.get(functionName);
        if (fn && fn.body) return calleeShape(fn, record, record.file, 'base');
      }
      // A free function in an imported file (no contract, no
      // state of its own): it is traced with the defining file's
      // free functions as its callee set and no state vars.
      const from = byFile.get(normalizePosix(file));
      if (from) {
        for (const imp of from.imports) {
          if (imp.resolvedFile === null) continue;
          const target = byFile.get(imp.resolvedFile);
          if (target && target.freeFunctions.has(functionName)) {
            const fn = target.freeFunctions.get(functionName);
            if (fn && fn.body) {
              return {
                fn,
                record: null,
                functionsByName: target.freeFunctions,
                stateVars: new Set(),
                stateVarTypes: new Map(),
                file: target.file,
                contractName: null,
                via: 'free-function',
              };
            }
          }
        }
      }
      return null;
    },
    // Resolve a library call `recv.method(...)` where the
    // receiver has struct type `receiverTypeText` (for
    // example `ExitBookLib.State`): the `using for` binding.
    // Type-directed first: the qualifier of the receiver type
    // names the library, resolved through the importing file's
    // imports. Otherwise (no qualifier, or the qualifier does
    // not resolve) a scan of the libraries the file imports:
    // exactly one defining `methodName` with a first parameter
    // of the receiver's struct type wins. Any unresolvable
    // import fails the scan (a second match could hide there).
    // Returns the uniform callee shape, or null.
    resolveLibraryCall(fromFile, receiverTypeText, methodName) {
      if (typeof fromFile !== 'string' || typeof receiverTypeText !== 'string'
        || typeof methodName !== 'string') return null;
      const structName = lastSegment(receiverTypeText);
      if (structName === '') return null;
      const qualifier = receiverTypeText.includes('.')
        ? receiverTypeText.slice(0, receiverTypeText.lastIndexOf('.')) : null;
      const matches = (record) => {
        if (!record || record.kind !== 'library') return false;
        const fn = record.functionsByName.get(methodName);
        if (!fn || !fn.body) return false;
        const first = (fn.params || [])[0];
        return !!first && lastSegment(first.type) === structName;
      };
      if (qualifier) {
        const libName = lastSegment(qualifier);
        const resolved = resolveSymbol(fromFile, libName);
        if (resolved && matches(resolved.contract)) {
          return calleeShape(
            resolved.contract.functionsByName.get(methodName),
            resolved.contract, resolved.file, 'library',
          );
        }
        return null;
      }
      const from = byFile.get(normalizePosix(fromFile));
      if (!from) return null;
      if (!from.importsResolved) return null;
      const found = [];
      const seen = new Set();
      const scan = (fileRecord) => {
        for (const record of fileRecord.contractsByName.values()) {
          if (matches(record) && !seen.has(record.name)) {
            seen.add(record.name);
            found.push(record);
          }
        }
      };
      scan(from);
      for (const imp of from.imports) {
        if (imp.resolvedFile === null) continue;
        scan(byFile.get(imp.resolvedFile));
      }
      if (found.length !== 1) return null;
      const record = found[0];
      return calleeShape(record.functionsByName.get(methodName), record, record.file, 'library');
    },
    // Resolve a qualified library call `Lib.fn(...)`: the
    // qualifier names a library visible from `fromFile`.
    // With `argc` (round 257), the overload must be
    // unique at that arity: functionsByName collapses
    // overloads, so proving a fact from the collapsed
    // body could prove it from the wrong definition —
    // ambiguous name + arity resolves to null instead.
    // Without `argc` the legacy collapsed lookup stands.
    resolveQualifiedCall(fromFile, qualifierName, methodName, argc) {
      if (typeof fromFile !== 'string' || typeof qualifierName !== 'string'
        || typeof methodName !== 'string') return null;
      const resolved = resolveSymbol(fromFile, lastSegment(qualifierName));
      if (!resolved || resolved.contract.kind !== 'library') return null;
      let fn;
      if (Number.isInteger(argc)) {
        const candidates = (resolved.contract.functions || [])
          .filter((candidate) => candidate.name === methodName
            && (candidate.params || []).length === argc);
        if (candidates.length !== 1) return null;
        [fn] = candidates;
      } else {
        fn = resolved.contract.functionsByName.get(methodName);
      }
      if (!fn || !fn.body) return null;
      return calleeShape(fn, resolved.contract, resolved.file, 'library-qualified');
    },
  };
  return index;
}

module.exports = {
  buildFileIndex,
  fileIndexFromRecord,
  fileIndexForRecord,
  scanImports,
  resolveImportPath,
  normalizePosix,
  lastSegment,
};

// Build a file index from a detector input record
// (round 190, F-01 — the record-schema decision).
//
// A record carries its project files SERIALIZABLY as
// `files: [{ filename, content }]`, so the index
// survives the JSON round-trip in `runDetector` / the
// CLI (a live index object, with Maps and methods,
// does not — `record.fileIndex` is honored only on a
// direct in-process call, where it arrives intact).
// Detectors that accept an index rebuild it from
// `record.files` on every scan; a record without
// `files` analyzes exactly one file, as before.
//
// Caps (fail closed, never throw): at most 200 files,
// each at most MAX_CONTENT_CHARS (1,000,000), 8,000,000
// characters in total. A malformed entry is skipped;
// when nothing usable remains, the result is undefined
// (no index) rather than an error — the detector then
// runs single-file, exactly as it would on a bare
// record. The primary file's own content is NOT
// re-read here: the caller already holds it in
// `record.content`; `files` are the siblings (the
// primary file itself SHOULD be listed among them so
// resolution can find it — the sweeps do that).
const MAX_RECORD_FILES = 200;
const MAX_RECORD_FILES_CHARS = 8_000_000;
const MAX_FILE_CHARS = 1_000_000;

function fileIndexFromRecord(record) {
  if (!record || typeof record !== 'object') return undefined;
  if (record.fileIndex && typeof record.fileIndex.getBaseContract === 'function') {
    return record.fileIndex;
  }
  if (!Array.isArray(record.files) || record.files.length === 0) return undefined;
  if (record.files.length > MAX_RECORD_FILES) return undefined;
  let totalChars = 0;
  const entries = [];
  for (const entry of record.files) {
    if (!entry || typeof entry.filename !== 'string' || typeof entry.content !== 'string') continue;
    if (entry.filename === '' || entry.content.length > MAX_FILE_CHARS) continue;
    totalChars += entry.content.length;
    if (totalChars > MAX_RECORD_FILES_CHARS) return undefined;
    entries.push({ file: entry.filename, content: entry.content });
  }
  if (entries.length === 0) return undefined;
  return buildFileIndex(entries);
}

// The index a detector scan uses for one record (round
// 190, F-01): the record-carried file set when one is
// present (`fileIndexFromRecord` above — a live in-process
// index wins, else the serializable `record.files`), and
// otherwise a single-file index built from the record's
// OWN content. The fallback uses only data the record
// already carries — the detector parses that content
// either way — so a self-contained single file (base and
// library in the same file, flattened sources) resolves
// its own cross-contract shapes, while a bare record
// still analyzes exactly one file. The fallback never
// invents files and never reads the disk; a record whose
// content fails to parse yields an index with no
// contracts, and every consumer fails closed on it.
// Returns undefined only when the record has no usable
// string content at all (the caller's scanRecord rejects
// such a record before this is reached).
function fileIndexForRecord(record) {
  const fromRecord = fileIndexFromRecord(record);
  if (fromRecord) return fromRecord;
  if (!record || typeof record.content !== 'string' || record.content === '') return undefined;
  const file = typeof record.filename === 'string' && record.filename !== ''
    ? record.filename : 'record.sol';
  return buildFileIndex([{ file, content: record.content }]);
}
