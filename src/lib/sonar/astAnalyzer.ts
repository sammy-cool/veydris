import ts from "typescript";
import { CodeIssue, IssueSeverity } from "./types";

/**
 * Enterprise AST-Based Static Application Security Testing (SAST) Engine:
 * Traverses real syntax trees using the TypeScript Compiler API.
 * Eliminates regex false positives by analyzing AST node types rather than raw strings.
 */
export class AstQualityAnalyzer {
  public static analyzeAst(code: string, fileName = "source.ts"): CodeIssue[] {
    const issues: CodeIssue[] = [];

    // TypeScript ScriptKind detection
    const isJsx = fileName.endsWith(".tsx") || fileName.endsWith(".jsx");
    const scriptKind = fileName.endsWith(".ts") || fileName.endsWith(".tsx")
      ? (isJsx ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
      : (isJsx ? ts.ScriptKind.JSX : ts.ScriptKind.JS);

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

    function getLineAndColumn(pos: number) {
      const { line, character } = sourceFile.getLineAndCharacterOfPosition(pos);
      return { line: line + 1, column: character + 1 };
    }

    function getNodeSnippet(node: ts.Node): string {
      return node.getText(sourceFile).slice(0, 150);
    }

    function visit(node: ts.Node) {
      // 1. Direct eval() or new Function() AST invocation
      if (ts.isCallExpression(node)) {
        const expression = node.expression;

        if (ts.isIdentifier(expression) && expression.text === "eval") {
          const loc = getLineAndColumn(node.getStart(sourceFile));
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
            snippet: getNodeSnippet(node),
            message: `Line ${loc.line}: Use of 'eval()' allows arbitrary remote code execution via AST invocation.`,
            remediation: "Parse data securely using JSON.parse() or structured logic instead of dynamic code evaluation.",
          });
        }

        // 2. Dangerous SQL concatenation or template literals inside db query calls
        if (
          ts.isPropertyAccessExpression(expression) &&
          ["query", "raw", "execute"].includes(expression.name.text) &&
          node.arguments.length > 0
        ) {
          const firstArg = node.arguments[0];
          const isPlusConcat =
            ts.isBinaryExpression(firstArg) &&
            firstArg.operatorToken.kind === ts.SyntaxKind.PlusToken;
          const isTemplateLiteral =
            ts.isTemplateExpression(firstArg) &&
            firstArg.templateSpans.length > 0;

          if (isPlusConcat || isTemplateLiteral) {
            const loc = getLineAndColumn(firstArg.getStart(sourceFile));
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
              snippet: getNodeSnippet(firstArg),
              message: `Line ${loc.line}: Database query method '${expression.name.text}()' receives dynamically concatenated or interpolated query in AST.`,
              remediation: "Use parameterized queries or ORM binding (e.g. db.query('SELECT * WHERE id = $1', [id])).",
            });
          }
        }
      }

      // 3. new Function("...") invocation
      if (ts.isNewExpression(node)) {
        if (ts.isIdentifier(node.expression) && node.expression.text === "Function") {
          const loc = getLineAndColumn(node.getStart(sourceFile));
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
            snippet: getNodeSnippet(node),
            message: `Line ${loc.line}: 'new Function()' constructor dynamically evaluates code with elevated privileges.`,
            remediation: "Replace dynamic Function construction with typed static handlers.",
          });
        }
      }

      // 4. Binary Expression Assignment to innerHTML / outerHTML
      if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken
      ) {
        const left = node.left;
        if (ts.isPropertyAccessExpression(left)) {
          const propName = left.name.text;
          if (propName === "innerHTML" || propName === "outerHTML") {
            const loc = getLineAndColumn(node.getStart(sourceFile));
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
              snippet: getNodeSnippet(node),
              message: `Line ${loc.line}: Direct assignment to '${propName}' detected in AST traversal.`,
              remediation: "Use 'textContent' or sanitize HTML payload using DOMPurify before DOM assignment.",
            });
          }
        }
      }

      ts.forEachChild(node, visit);
    }

    visit(sourceFile);
    return issues;
  }
}
