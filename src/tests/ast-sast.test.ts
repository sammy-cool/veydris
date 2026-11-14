import { describe, it, expect } from "vitest";
import { AstQualityAnalyzer } from "@/lib/sonar/astAnalyzer";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";

describe("Category 1.2: AST-Based SAST Analysis (TypeScript Compiler API)", () => {
  it("detects real AST dangerous sinks accurately without comment false-positives", () => {
    const codeWithComments = `
      // This is a comment: document.body.innerHTML = malicious;
      /* Another comment: eval("doSomethingEvil()") */
      function safeFunction() {
        const text = "safe string";
        return text;
      }
    `;

    const astIssues = AstQualityAnalyzer.analyzeAst(codeWithComments, "sample.ts");
    expect(astIssues.length).toBe(0); // Comments must never trigger AST issues!

    const vulnerableCode = `
      function runDynamic(userInput: string) {
        // Real dangerous AST node
        eval(userInput);
        const element = document.getElementById("app");
        element.innerHTML = userInput;
      }
    `;

    const realIssues = AstQualityAnalyzer.analyzeAst(vulnerableCode, "app.ts");
    expect(realIssues.length).toBeGreaterThanOrEqual(2);
    expect(realIssues.some((i) => i.ruleId === "S1523")).toBe(true);
    expect(realIssues.some((i) => i.ruleId === "S5247")).toBe(true);
  });

  it("detects dynamic SQL string concatenation in AST call expressions", () => {
    const sqlCode = `
      async function getUser(db: any, id: string) {
        return await db.query("SELECT * FROM users WHERE id = '" + id + "'");
      }
    `;

    const issues = AstQualityAnalyzer.analyzeAst(sqlCode, "repository.ts");
    const sqlIssue = issues.find((i) => i.ruleId === "S3649");
    expect(sqlIssue).toBeDefined();
    expect(sqlIssue?.title).toContain("SQL Injection");
  });

  it("detects prototype pollution attempts via AST property and element assignment", () => {
    const protoCode = `
      function mergePayload(target: any, key: string, value: any) {
        target.__proto__ = value;
        target["__proto__"] = value;
      }
    `;

    const issues = AstQualityAnalyzer.analyzeAst(protoCode, "sanitizer.ts");
    const protoIssues = issues.filter((i) => i.ruleId === "S6105");
    expect(protoIssues.length).toBeGreaterThanOrEqual(1);
    expect(protoIssues[0].title).toContain("Prototype Pollution");
  });

  it("detects unsanitized dynamic path traversal in file system operations", () => {
    const pathCode = `
      import fs from "node:fs";
      function readUserFile(userId: string) {
        return fs.readFileSync("/data/users/" + userId);
      }
    `;

    const issues = AstQualityAnalyzer.analyzeAst(pathCode, "fileService.ts");
    const pathIssue = issues.find((i) => i.ruleId === "S2083");
    expect(pathIssue).toBeDefined();
    expect(pathIssue?.title).toContain("Path Traversal");
  });

  it("detects insecure archive extraction (Zip Slip) without boundary checks", () => {
    const zipCode = `
      function unpack(entry: any, outDir: string) {
        fs.createWriteStream(path.join(outDir, entry.path));
      }
    `;

    const issues = AstQualityAnalyzer.analyzeAst(zipCode, "extractor.ts");
    const zipIssue = issues.find((i) => i.ruleId === "S6096");
    expect(zipIssue).toBeDefined();
    expect(zipIssue?.title).toContain("Zip Slip");
  });

  it("integrates seamlessly into CodeQualityAnalyzer without regressions", () => {
    const tsCode = `
      export function executeCode(str: string) {
        eval(str);
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(tsCode, "executor.ts", "typescript");
    expect(report.issues.some((i) => i.ruleId === "S1523")).toBe(true);
    expect(report.qualityGate).toBe("FAILED");
  });
});
