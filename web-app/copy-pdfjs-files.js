// Copies the pdf.js worker and its wasm decoders from the installed
// pdfjs-dist into public/scripts/, which the build copies to build/scripts/.
// The PDF preview loads them at run time (PreviewPDF.tsx), and they must
// come from the same pdfjs-dist version as the pdf.js code that react-pdf
// bundles into the app. Running this before every build keeps them so after
// an update of pdfjs-dist: the copies change, and so does web-app/build.
//
// With --check it copies nothing, lists every file of public/scripts/ that
// differs from the installed pdfjs-dist, and exits with status 1 if there
// is one. The Web App Build Check runs it before the build.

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
const wanted = new Set(files.map(([, to]) => path.basename(to)));
// Files in wasm/ that the installed pdfjs-dist does not have.
const extra = fs.existsSync(wasmTo)
  ? fs.readdirSync(wasmTo).filter((name) => !wanted.has(name))
  : [];

if (check) {
  const stale = files
    .filter(
      ([from, to]) =>
        !fs.existsSync(to) || !fs.readFileSync(from).equals(fs.readFileSync(to)),
    )
    .map(([, to]) => to)
    .concat(extra.map((name) => path.join(wasmTo, name)));
  const version = require(path.join(pdfjsDist, "package.json")).version;
  for (const file of stale) {
    console.error(
      `${path.relative(__dirname, file)} does not match pdfjs-dist ${version}`,
    );
  }
  if (stale.length > 0) {
    console.error("Run 'node copy-pdfjs-files.js' and commit the result.");
    process.exit(1);
  }
  console.log(`public/scripts matches pdfjs-dist ${version}.`);
} else {
  // Copy over the files in place, without removing the directory first,
  // so that two scripts that run this at the same time do not fail.
  fs.mkdirSync(wasmTo, { recursive: true });
  for (const [from, to] of files) {
    fs.copyFileSync(from, to);
  }
  // A file that a later version drops does not stay behind.
  for (const name of extra) {
    fs.rmSync(path.join(wasmTo, name), { force: true });
  }
}
