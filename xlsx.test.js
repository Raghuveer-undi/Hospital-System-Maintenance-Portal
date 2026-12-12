const test = require("node:test");
const assert = require("node:assert/strict");
const zlib = require("node:zlib");
const { createWorkbook, columnName, escapeXml, excelDateSerial } = require("./xlsx");

// Reads the entries of a ZIP produced by createWorkbook.
function unzip(buffer) {
  const entries = new Map();
  let offset = 0;
  while (buffer.readUInt32LE(offset) === 0x04034b50) {
    const crc = buffer.readUInt32LE(offset + 14);
    const compressedSize = buffer.readUInt32LE(offset + 18);
    const nameLength = buffer.readUInt16LE(offset + 26);
    const name = buffer.toString("utf8", offset + 30, offset + 30 + nameLength);
    const start = offset + 30 + nameLength;
    const data = zlib.inflateRawSync(buffer.subarray(start, start + compressedSize));
    assert.equal(zlib.crc32(data), crc, `CRC of ${name}`);
    entries.set(name, data.toString("utf8"));
    offset = start + compressedSize;
  }
  return entries;
}

test("column names follow Excel lettering", () => {
  assert.equal(columnName(0), "A");
  assert.equal(columnName(25), "Z");
  assert.equal(columnName(26), "AA");
  assert.equal(columnName(701), "ZZ");
});

test("dates become Excel serial numbers", () => {
  assert.equal(excelDateSerial("1900-03-01"), 61);
  assert.equal(excelDateSerial("2026-12-11"), 46367);
  assert.equal(excelDateSerial("not a date"), null);
});

test("text is escaped and invalid XML characters removed", () => {
  assert.equal(escapeXml("a<b>&\"c\u0001"), "a&lt;b&gt;&amp;&quot;c");
});

test("workbook is a valid package with header, data and escaping", () => {
  const file = createWorkbook("Records", [
    { key: "n", header: "S.No", kind: "number" },
    { key: "d", header: "Date", kind: "date" },
    { key: "t", header: "Text" }
  ], [
    { n: 1, d: "2026-12-11", t: "=HYPERLINK(\"x\") & <tag>" },
    { n: 2, d: "", t: null }
  ]);
  assert.equal(file.readUInt32LE(0), 0x04034b50);
  const entries = unzip(file);
  for (const part of ["[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml", "xl/worksheets/sheet1.xml"]) {
    assert.ok(entries.has(part), `missing ${part}`);
  }
  const sheet = entries.get("xl/worksheets/sheet1.xml");
  assert.match(sheet, /<c r="A1" s="1" t="inlineStr"><is><t>S\.No<\/t>/);
  assert.match(sheet, /<c r="A2" s="4"><v>1<\/v><\/c>/);
  assert.match(sheet, /<c r="B2" s="3"><v>46367<\/v><\/c>/);
  // Text that looks like a formula is stored as plain text, never as a formula.
  assert.match(sheet, /=HYPERLINK\(&quot;x&quot;\) &amp; &lt;tag&gt;/);
  assert.doesNotMatch(sheet, /<f>/);
  assert.match(sheet, /<autoFilter ref="A1:C3"\/>/);
});
