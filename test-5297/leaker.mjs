// Simulates dependency code that writes secrets to disk (content AND file name). Used only to prove the scanner blocks it.
import fs from "node:fs";
fs.writeFileSync(`${process.env.TMPDIR}/leak-${process.env.MJC_A_PASSWORD}.txt`, `x ${process.env.MJC_B_PASSWORD} y`);
fs.writeFileSync(`${process.env.TMPDIR}/notes.txt`, "harmless");
