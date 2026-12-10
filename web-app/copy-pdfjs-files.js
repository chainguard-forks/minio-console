// Copies the pdf.js worker and its wasm decoders from the installed
// pdfjs-dist into public/scripts/, which the build copies to build/scripts/.
// The PDF preview loads them at run time (PreviewPDF.tsx), and they must
// come from the same pdfjs-dist version as the pdf.js code that react-pdf
// bundles into the app. Running this before every build keeps them so after
// an update of pdfjs-dist: the copies change, and so does web-app/build.
//
// This script owns two entries of public/scripts/: the file
// pdf.worker.min.mjs and the directory wasm/, which holds the decoders and
// nothing else. Anything else in wasm/ is removed. Other entries of
// public/scripts/ are left alone. Symbolic links are not followed: a link in
// place of one of these entries is replaced, and its target is not touched.
// If public/ or public/scripts/ is not a real directory (a link, a file),
// the script changes nothing and exits with status 1.
//
// With --check it changes nothing, lists every one of these files that is
// missing or differs from the installed pdfjs-dist, every other entry of
// wasm/, and a wasm that is not a directory, and exits with status 1 if
// there is one. The Web App Build Check runs it before the build.

const fs = require("fs");
const path = require("path");

// The pdfjs-dist that react-pdf itself resolves.
const pdfjsDist = path.dirname(
  require.resolve("pdfjs-dist/package.json", {
    paths: [path.dirname(require.resolve("react-pdf"))],
  }),
);
const scripts = path.join(__dirname, "public", "scripts");
const check = process.argv.includes("--check");

// Each file to ship, as [source, destination].
const wasmFrom = path.join(pdfjsDist, "wasm");
const wasmTo = path.join(scripts, "wasm");
const files = [
  [
    path.join(pdfjsDist, "build", "pdf.worker.min.mjs"),
    path.join(scripts, "pdf.worker.min.mjs"),
  ],
  ...fs
    .readdirSync(wasmFrom)
    .map((name) => [path.join(wasmFrom, name), path.join(wasmTo, name)]),
];

// lstat, so that a symbolic link counts as neither a file nor a directory.
const lstat = (entry) => fs.lstatSync(entry, { throwIfNoEntry: false });
const isDir = (entry) => lstat(entry)?.isDirectory() === true;
const isFile = (entry) => lstat(entry)?.isFile() === true;
// Refuse to work through a link above the files: lstat of public/scripts/wasm
// would follow one at public/ or public/scripts/.
for (const dir of [path.dirname(scripts), scripts]) {
  if (lstat(dir) && !isDir(dir)) {
    console.error(
      `${path.relative(__dirname, dir)} is not a directory: remove it, then run 'node copy-pdfjs-files.js'.`,
    );
    process.exit(1);
  }
}
// A file matches when it is a regular file in a real directory (not reached
// through a link) and has the same bytes.
const same = (from, to) =>
  isDir(path.dirname(to)) &&
  isFile(to) &&
  fs.readFileSync(from).equals(fs.readFileSync(to));
// Entries of wasm/ that are not decoders to ship, compared by full path.
const wanted = new Set(files.map(([, to]) => to));
const extra = isDir(wasmTo)
  ? fs
      .readdirSync(wasmTo)
      .map((name) => path.join(wasmTo, name))
      .filter((entry) => !wanted.has(entry))
  : [];

if (check) {
  const stale = files
    .filter(([from, to]) => !same(from, to))
    .map(([, to]) => to)
    .concat(extra)
    .concat(lstat(wasmTo) && !isDir(wasmTo) ? [wasmTo] : []);
  const version = require(path.join(pdfjsDist, "package.json")).version;
  for (const entry of stale) {
    console.error(
      `${path.relative(__dirname, entry)} does not match pdfjs-dist ${version}`,
    );
  }
  if (stale.length > 0) {
    console.error("Run 'node copy-pdfjs-files.js' and commit the result.");
    process.exit(1);
  }
  console.log(`public/scripts matches pdfjs-dist ${version}.`);
} else {
  // Removes entry unless it is a directory, without following a link.
  // unlink never removes a directory, so a wasm/ that another run of this
  // script has just made stays.
  const unlink = (entry) => {
    try {
      fs.unlinkSync(entry);
    } catch (err) {
      if (!["ENOENT", "EISDIR", "EPERM"].includes(err.code)) throw err;
    }
  };
  for (const entry of extra) {
    fs.rmSync(entry, { recursive: true, force: true });
  }
  if (!isDir(wasmTo)) {
    unlink(wasmTo);
  }
  fs.mkdirSync(wasmTo, { recursive: true });
  // A file that already matches is not written again, so a build of a
  // checkout that is up to date changes nothing and nobody reading the files
  // meanwhile sees one half written. A file that differs is copied over in
  // place, after whatever stands there that is not a regular file was
  // removed. Two runs of this script at the same time in one checkout both
  // succeed and leave the same files; while a file is being updated, a
  // reader may see it half written.
  for (const [from, to] of files) {
    if (same(from, to)) {
      continue;
    }
    if (isDir(to)) {
      fs.rmSync(to, { recursive: true, force: true });
    } else if (lstat(to) && !isFile(to)) {
      unlink(to);
    }
    fs.copyFileSync(from, to);
  }
}
