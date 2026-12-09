// Copies the pdf.js worker and its wasm decoders from the installed
// pdfjs-dist into public/scripts/, which the build copies to build/scripts/.
// The PDF preview loads them at run time (PreviewPDF.tsx), and they must
// come from the same pdfjs-dist version as the pdf.js code that react-pdf
// bundles into the app. Running this before every build keeps them so after
// an update of pdfjs-dist: the copies change, and so does web-app/build.

const fs = require("fs");
const path = require("path");

// The pdfjs-dist that react-pdf itself resolves.
const pdfjsDist = path.dirname(
  require.resolve("pdfjs-dist/package.json", {
    paths: [path.dirname(require.resolve("react-pdf"))],
  }),
);
const scripts = path.join(__dirname, "public", "scripts");

fs.copyFileSync(
  path.join(pdfjsDist, "build", "pdf.worker.min.mjs"),
  path.join(scripts, "pdf.worker.min.mjs"),
);

// Replace the whole directory, so that a file a later version drops does
// not stay behind.
const wasmFrom = path.join(pdfjsDist, "wasm");
const wasmTo = path.join(scripts, "wasm");
fs.rmSync(wasmTo, { recursive: true, force: true });
fs.mkdirSync(wasmTo);
for (const name of fs.readdirSync(wasmFrom)) {
  fs.copyFileSync(path.join(wasmFrom, name), path.join(wasmTo, name));
}
