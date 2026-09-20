import fs from "node:fs/promises";
import path from "node:path";
import { Workbook, SpreadsheetFile } from "@oai/artifact-tool";

const [rankingCsv, sampleCsv, outputPath] = process.argv.slice(2);
if (!rankingCsv || !sampleCsv || !outputPath) throw new Error("usage: ranking.csv sample.csv output.xlsx");

const sampleText = await fs.readFile(sampleCsv, "utf8");
const workbook = await Workbook.fromCSV(sampleText, { sheetName: "Stratified sample" });

const notes = workbook.worksheets.add("Method");
notes.getRange("A1:B11").values = [
  ["Popularity ranking and stratified sample", ""],
  ["Source", "https://github.com/moreyoun/clawhub_dataset_20260907"],
  ["Source table", "metadata/skills.parquet"],
  ["Dataset snapshot", "2026-09-07 dataset; local manifest generated 2026-09-12"],
  ["Ranking rule", "downloads descending; ties broken by stars, all-time installs, current installs, publisher, slug"],
  ["Eligibility", "md_file_exists = true"],
  ["Eligible skills", 79536],
  ["Sampling design", "10 equal-sized popularity rank bands; 100 deterministic selections per band"],
  ["Sample size", 1000],
  ["Seed", "20260919"],
  ["Interpretation", "D1 is the most popular 10%; D10 is the least popular 10%"],
];

for (const name of ["Stratified sample"]) {
  const sheet = workbook.worksheets.getItem(name);
  sheet.showGridLines = false;
  sheet.freezePanes.freezeRows(1);
  sheet.freezePanes.freezeColumns(name === "Stratified sample" ? 3 : 1);
  const used = sheet.getUsedRange();
  used.format.font = { name: "Arial", size: 10, color: "#202124" };
  const header = used.getRow(0);
  header.format.fill = "#243B53";
  header.format.font = { name: "Arial", size: 10, bold: true, color: "#FFFFFF" };
  header.format.wrapText = true;
  header.format.rowHeight = 34;
  used.format.columnWidth = 14;
  header.format.rowHeight = 34;
  sheet.getRange(name === "Stratified sample" ? "D:F" : "B:D").format.columnWidth = 20;
  sheet.getRange(name === "Stratified sample" ? "Y:Z" : "V:W").format.columnWidth = 28;
}

notes.showGridLines = false;
notes.getRange("A1:B11").format.font = { name: "Arial", size: 10, color: "#202124" };
notes.getRange("A1:B1").format.font = { name: "Arial", size: 15, bold: true, color: "#243B53" };
notes.getRange("A2:A11").format.font = { name: "Arial", size: 10, bold: true, color: "#243B53" };
notes.getRange("A1:B11").format.autofitRows();
notes.getRange("A1").format.columnWidth = 22;
notes.getRange("B1").format.columnWidth = 75;
notes.getRange("B2:B11").format.wrapText = true;

await fs.mkdir(path.dirname(outputPath), { recursive: true });
const output = await SpreadsheetFile.exportXlsx(workbook);
await output.save(outputPath);

console.log((await workbook.inspect({ kind: "table", sheetId: "Method", range: "A1:B11", include: "values,formulas", tableMaxRows: 12, tableMaxCols: 3 })).ndjson);
console.log((await workbook.inspect({ kind: "table", sheetId: "Stratified sample", range: "A1:J18", include: "values,formulas", tableMaxRows: 18, tableMaxCols: 10 })).ndjson);
console.log((await workbook.inspect({ kind: "match", searchTerm: "#REF!|#DIV/0!|#VALUE!|#NAME\\?|#N/A|#NUM!|#NULL!|#SPILL!|#CALC!", options: { useRegex: true, maxResults: 300 }, summary: "final formula error scan" })).ndjson);

const preview = await workbook.render({ sheetName: "Method", range: "A1:B11", scale: 1.5, format: "png" });
await fs.writeFile(path.join(path.dirname(outputPath), "method_preview.png"), new Uint8Array(await preview.arrayBuffer()));
