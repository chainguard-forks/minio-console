// Copies the pdf.js worker and its wasm decoders from the installed
// pdfjs-dist into public/scripts/, which the build copies to build/scripts/.
// The PDF preview loads them at run time (PreviewPDF.tsx), and they must
// come from the same pdfjs-dist version as the pdf.js code that react-pdf
// bundles into the app. Running this before every build keeps them so after
// an update of pdfjs-dist: the copies change, and so does web-app/build.
//
// public/scripts/ holds these files and nothing else: anything else found
// there, in wasm/ or beside it, is removed.
//
// With --check it changes nothing, lists every file of public/scripts/ that
// differs from the installed pdfjs-dist, is missing, or is not one of these
// files, and exits with status 1 if there is one. The Web App Build Check
// runs it before the build.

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

const isDir = (entry) =>
  fs.existsSync(entry) && fs.statSync(entry).isDirectory();
const isFile = (entry) => fs.existsSync(entry) && fs.statSync(entry).isFile();
const list = (dir) =>
  isDir(dir) ? fs.readdirSync(dir).map((name) => path.join(dir, name)) : [];
// Entries of public/scripts/ and of its wasm/ that are in the way, compared
// by full path: one that is not to be shipped, a directory where a file to
// ship belongs, and a wasm that is not a directory.
const wanted = new Set(files.map(([, to]) => to));
const unwanted = (entry) => !wanted.has(entry) || isDir(entry);
const extra = list(scripts)
  .filter((entry) => entry !== wasmTo && unwanted(entry))
  .concat(list(wasmTo).filter(unwanted))
  .concat(fs.existsSync(wasmTo) && !isDir(wasmTo) ? [wasmTo] : []);

if (check) {
  const stale = files
    .filter(
      ([from, to]) =>
        !isFile(to) || !fs.readFileSync(from).equals(fs.readFileSync(to)),
    )
    .map(([, to]) => to)
    .concat(extra.filter((entry) => !wanted.has(entry)));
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
  // Remove what is not to be shipped, then copy over the files in place.
  // Nothing is staged under another name and the wasm/ directory is never
  // removed, so two scripts that run this at the same time in one checkout
  // both succeed and leave the same files.
  for (const entry of extra) {
    fs.rmSync(entry, { recursive: true, force: true });
  }
  fs.mkdirSync(wasmTo, { recursive: true });
  for (const [from, to] of files) {
    fs.copyFileSync(from, to);
  }
}
