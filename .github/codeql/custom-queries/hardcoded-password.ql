/**
 * @name Hardcoded password in variable assignment
 * @description Passwords assigned as string literals
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id js/custom-hardcoded-password
 * @tags security
 *       external/cwe/cwe-798
 */

import javascript

from VariableDeclarator vd, StringLiteral sl, string name
where
  vd.getInit() = sl and
  name = vd.getBindingPattern().(VarDecl).getName() and
  name.regexpMatch("(?i).*(password|passwd|pwd|secret|token|api_key).*") and
  sl.getValue().length() > 3 and
  not sl.getValue().regexpMatch("(?i)(changeme|placeholder|example|xxx|test|dummy).*")
select vd, "Hardcoded password in variable: " + name
