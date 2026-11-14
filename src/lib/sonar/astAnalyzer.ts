import ts from "typescript";
import { CodeIssue } from "./types";

function detectScriptKind(fileName: string): ts.ScriptKind {
  const isJsx = fileName.endsWith(".tsx") || fileName.endsWith(".jsx");
  const isTs = fileName.endsWith(".ts") || fileName.endsWith(".tsx");
  if (isTs) {
    return isJsx ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  }
  return isJsx ? ts.ScriptKind.JSX : ts.ScriptKind.JS;
}

function getLineAndColumn(pos: number, sourceFile: ts.SourceFile) {
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: line + 1, column: character + 1 };
}

function getNodeSnippet(node: ts.Node, sourceFile: ts.SourceFile): string {
  return node.getText(sourceFile).slice(0, 150);
}

function checkEvalCall(node: ts.CallExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  const expression = node.expression;
  if (ts.isIdentifier(expression) && expression.text === "eval") {
    const loc = getLineAndColumn(node.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S1523-${loc.line}-${loc.column}`,
      ruleId: "S1523",
      category: "VULNERABILITY",
      severity: "BLOCKER",
      title: "Dangerous Dynamic Code Execution: eval()",
      cweId: "CWE-95",
      effortMin: 45,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(node, sourceFile),
      message: `Line ${loc.line}: Use of 'eval()' allows arbitrary remote code execution via AST invocation.`,
      remediation: "Parse data securely using JSON.parse() or structured logic instead of dynamic code evaluation.",
    });
  }
}

function checkSqlConcatenation(node: ts.CallExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  const expression = node.expression;
  if (
    !ts.isPropertyAccessExpression(expression) ||
    !["query", "raw", "execute"].includes(expression.name.text) ||
    node.arguments.length === 0
  ) {
    return;
  }

  const firstArg = node.arguments[0];
  const isPlusConcat =
    ts.isBinaryExpression(firstArg) &&
    firstArg.operatorToken.kind === ts.SyntaxKind.PlusToken;
  const isTemplateLiteral =
    ts.isTemplateExpression(firstArg) &&
    firstArg.templateSpans.length > 0;

  if (isPlusConcat || isTemplateLiteral) {
    const loc = getLineAndColumn(firstArg.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S3649-${loc.line}-${loc.column}`,
      ruleId: "S3649",
      category: "VULNERABILITY",
      severity: "BLOCKER",
      title: "SQL Injection: Dynamic AST String Concatenation",
      cweId: "CWE-89",
      effortMin: 45,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(firstArg, sourceFile),
      message: `Line ${loc.line}: Database query method '${expression.name.text}()' receives dynamically concatenated or interpolated query in AST.`,
      remediation: "Use parameterized queries or ORM binding (e.g. db.query('SELECT * WHERE id = $1', [id])).",
    });
  }
}

function checkPathTraversal(node: ts.CallExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  const expression = node.expression;
  if (
    !ts.isPropertyAccessExpression(expression) ||
    !["readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync", "unlink", "unlinkSync"].includes(expression.name.text) ||
    node.arguments.length === 0
  ) {
    return;
  }

  const firstArg = node.arguments[0];
  const hasDynamicConcat =
    (ts.isBinaryExpression(firstArg) && firstArg.operatorToken.kind === ts.SyntaxKind.PlusToken) ||
    (ts.isTemplateExpression(firstArg) && firstArg.templateSpans.length > 0);

  if (hasDynamicConcat) {
    const loc = getLineAndColumn(firstArg.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S2083-${loc.line}-${loc.column}`,
      ruleId: "S2083",
      category: "VULNERABILITY",
      severity: "CRITICAL",
      title: "Path Traversal: Unsanitized Dynamic File System Access",
      cweId: "CWE-22",
      effortMin: 35,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(firstArg, sourceFile),
      message: `Line ${loc.line}: File system operation 'fs.${expression.name.text}()' receives dynamically concatenated path string without path resolution boundary checks.`,
      remediation: "Sanitize user path inputs using path.basename(), and verify resolved paths reside within the intended root directory via path.resolve().startsWith(baseDir).",
    });
  }
}

function checkZipSlip(node: ts.CallExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  const expression = node.expression;
  if (
    !ts.isPropertyAccessExpression(expression) ||
    !["extract", "pipe", "createWriteStream"].includes(expression.name.text) ||
    node.arguments.length === 0
  ) {
    return;
  }

  const snippet = getNodeSnippet(node, sourceFile).toLowerCase();
  if (
    (snippet.includes("entry.path") || snippet.includes("entry.name") || snippet.includes("header.name")) &&
    !snippet.includes("startswith")
  ) {
    const loc = getLineAndColumn(node.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S6096-${loc.line}-${loc.column}`,
      ruleId: "S6096",
      category: "VULNERABILITY",
      severity: "CRITICAL",
      title: "Zip Slip: Insecure Archive Extraction Path Traversal",
      cweId: "CWE-29",
      effortMin: 45,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(node, sourceFile),
      message: `Line ${loc.line}: Archive extraction to destination directory does not verify that destination path is bounded within target directory.`,
      remediation: "Before writing extracted archive files, verify path.resolve(destDir, entry.path).startsWith(path.resolve(destDir) + path.sep).",
    });
  }
}

function checkCallExpressions(node: ts.CallExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  checkEvalCall(node, sourceFile, issues);
  checkSqlConcatenation(node, sourceFile, issues);
  checkPathTraversal(node, sourceFile, issues);
  checkZipSlip(node, sourceFile, issues);
}

function checkNewExpressions(node: ts.NewExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  if (ts.isIdentifier(node.expression) && node.expression.text === "Function") {
    const loc = getLineAndColumn(node.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S1523-FN-${loc.line}-${loc.column}`,
      ruleId: "S1523",
      category: "VULNERABILITY",
      severity: "BLOCKER",
      title: "Dynamic Function Constructor Execution",
      cweId: "CWE-95",
      effortMin: 30,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(node, sourceFile),
      message: `Line ${loc.line}: 'new Function()' constructor dynamically evaluates code with elevated privileges.`,
      remediation: "Replace dynamic Function construction with typed static handlers.",
    });
  }
}

function checkDomAssignment(node: ts.BinaryExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  const left = node.left;
  if (!ts.isPropertyAccessExpression(left)) return;
  const propName = left.name.text;
  if (propName === "innerHTML" || propName === "outerHTML") {
    const loc = getLineAndColumn(node.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S5247-${loc.line}-${loc.column}`,
      ruleId: "S5247",
      category: "VULNERABILITY",
      severity: "BLOCKER",
      title: "DOM-Based XSS: innerHTML Assignment in AST",
      cweId: "CWE-79",
      effortMin: 30,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(node, sourceFile),
      message: `Line ${loc.line}: Direct assignment to '${propName}' detected in AST traversal.`,
      remediation: "Use 'textContent' or sanitize HTML payload using DOMPurify before DOM assignment.",
    });
  }
}

function detectPrototypePollution(left: ts.Expression): string | null {
  if (ts.isElementAccessExpression(left)) {
    const arg = left.argumentExpression;
    if (ts.isStringLiteral(arg) && arg.text === "__proto__") {
      return "__proto__";
    }
  }
  if (ts.isPropertyAccessExpression(left)) {
    if (left.name.text === "__proto__") {
      return "__proto__";
    }
    if (
      left.name.text === "prototype" &&
      ts.isPropertyAccessExpression(left.expression) &&
      left.expression.name.text === "constructor"
    ) {
      return "constructor.prototype";
    }
  }
  return null;
}

function checkPrototypePollution(node: ts.BinaryExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  const descriptor = detectPrototypePollution(node.left);
  if (descriptor) {
    const loc = getLineAndColumn(node.getStart(sourceFile), sourceFile);
    issues.push({
      id: `AST-S6105-${loc.line}-${loc.column}`,
      ruleId: "S6105",
      category: "VULNERABILITY",
      severity: "BLOCKER",
      title: "Prototype Pollution: Direct Modification of Object Prototype",
      cweId: "CWE-1321",
      effortMin: 40,
      line: loc.line,
      column: loc.column,
      snippet: getNodeSnippet(node, sourceFile),
      message: `Line ${loc.line}: Direct property assignment to '${descriptor}' modifies global Object prototype.`,
      remediation: "Prevent modification of Object.prototype by validating property keys against '__proto__' and 'constructor', or use Object.create(null).",
    });
  }
}

function checkBinaryExpressions(node: ts.BinaryExpression, sourceFile: ts.SourceFile, issues: CodeIssue[]): void {
  if (node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    checkDomAssignment(node, sourceFile, issues);
    checkPrototypePollution(node, sourceFile, issues);
  }
}

/**
 * Enterprise AST-Based Static Application Security Testing (SAST) Engine:
 * Traverses real syntax trees using the TypeScript Compiler API.
 * Eliminates regex false positives by analyzing AST node types rather than raw strings.
 */
export class AstQualityAnalyzer {
  public static analyzeAst(code: string, fileName = "source.ts"): CodeIssue[] {
    const issues: CodeIssue[] = [];
    const scriptKind = detectScriptKind(fileName);

    let sourceFile: ts.SourceFile;
    try {
      sourceFile = ts.createSourceFile(
        fileName,
        code,
        ts.ScriptTarget.Latest,
        true,
        scriptKind
      );
    } catch {
      // Non-parseable code gracefully returns empty AST issues
      return issues;
    }

    function visit(node: ts.Node) {
      if (ts.isCallExpression(node)) {
        checkCallExpressions(node, sourceFile, issues);
      } else if (ts.isNewExpression(node)) {
        checkNewExpressions(node, sourceFile, issues);
      } else if (ts.isBinaryExpression(node)) {
        checkBinaryExpressions(node, sourceFile, issues);
      }

      ts.forEachChild(node, visit);
    }

    visit(sourceFile);
    return issues;
  }
}
