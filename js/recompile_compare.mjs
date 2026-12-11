// Compare a strict ESM source module with Bun's printed result using the shared parser and bindings.
import {
  ts, Facts, isFunctionLike, isPropertyName, isDeclarationName, declarationsIn,
  declarationListKind, scopeOf, cooked, kindName, fieldOf, parse,
} from './facts.mjs';
import { posix } from 'node:path';

const K = ts.SyntaxKind;
const ABSENT = Symbol('not a constant');
const LOGICAL = new Set([K.AmpersandAmpersandToken, K.BarBarToken, K.QuestionQuestionToken]);
const same = Object.is;

export class RecompileDifference extends Error {
  constructor(message, left, right, before, after) {
    super(message);
    this.name = 'RecompileDifference';
    const at = (node, file) => {
      if (!node) return null;
      const offset = node.getStart(file, false);
      const p = file.getLineAndCharacterOfPosition(offset);
      return { offset, line: p.line + 1, column: p.character + 1, kind: kindName(node) };
    };
    this.before = at(left, before);
    this.after = at(right, after);
  }
}

function plain(node) {
  while (node && ts.isParenthesizedExpression(node)) node = node.expression;
  return node;
}

function outerFunction(node) {
  for (let child=node,p=node.parent;p;child=p,p=p.parent) {
    if(!isFunctionLike(p)) continue;
    // A computed method/accessor key and a decorator execute in the enclosing scope.
    if((p.name===child && ts.isComputedPropertyName(child)) || ts.isDecorator(child)) continue;
    return p;
  }
  return node.getSourceFile();
}

function walk(node, visit) {
  visit(node);
  ts.forEachChild(node, child => { walk(child, visit); });
}

function hasTopAwait(node) {
  if(!ts.isSourceFile(outerFunction(node))) return false;
  let found = false;
  const visit = n => {
    if (found) return;
    if (isFunctionLike(n)) {
      if(n.name && ts.isComputedPropertyName(n.name)) visit(n.name.expression);
      for(const modifier of n.modifiers??[]) if(ts.isDecorator(modifier)) visit(modifier.expression);
      return;
    }
    if (ts.isAwaitExpression(n) || (ts.isForOfStatement(n) && n.awaitModifier)) found = true;
    ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

function hasHoistedOrSwitch(node) {
  let found = false;
  const visit = n => {
    if (found || isFunctionLike(n)) return;
    if (ts.isSwitchStatement(n) ||
        (ts.isVariableDeclarationList(n) && declarationListKind(n) === 'var')) found = true;
    ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

function containsNode(parent,node) {
  for(let current=node;current;current=current.parent) if(current===parent) return true;
  return false;
}

function taggedToken(node) {
  let current=node;
  while(current && (ts.isTemplateLiteralToken(current) || ts.isTemplateSpan(current) ||
        ts.isTemplateExpression(current))) current=current.parent;
  return Boolean(current && ts.isTaggedTemplateExpression(current));
}

class Side {
  constructor(text, index = 0) {
    this.facts = new Facts({ index, name: '/module.js', text });
    this.file = this.facts.sourceFile;
    this.constants = new WeakMap();
    this.pureCache = new WeakMap();
    this.symbols = new WeakMap();
    this.refs = new WeakMap();
    walk(this.file, node => {
      if ((ts.isTypeNode(node) && !ts.isExpressionWithTypeArguments(node)) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node) ||
          ts.isEnumDeclaration(node) || ts.isModuleDeclaration(node) || ts.isImportEqualsDeclaration(node) ||
          ts.isWithStatement(node) || ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
        throw new Error('unsupported module syntax: '+kindName(node)+' at '+node.getStart(this.file));
      }
    });
    if (this.file.parseDiagnostics.length) {
      const d = this.file.parseDiagnostics[0];
      throw new Error('JavaScript parse error at ' + d.start + ': ' +
        ts.flattenDiagnosticMessageText(d.messageText, ' '));
    }
  }
  symbol(node) {
    if (!this.symbols.has(node)) this.symbols.set(node, this.facts.resolve(node));
    return this.symbols.get(node);
  }
  ref(node) {
    if (!this.refs.has(node)) this.refs.set(node, this.facts.reference(node));
    return this.refs.get(node);
  }
  global(node, name) {
    return ts.isIdentifier(node) && node.text === name &&
      this.facts.idOf(this.symbol(node)) === null && !isPropertyName(node);
  }
  atom(given) {
    const node = plain(given);
    if (!node) return ABSENT;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return cooked(node);
    if (ts.isNumericLiteral(node)) return Number(node.text);
    if (ts.isBigIntLiteral(node)) {
      try { return BigInt(node.text.slice(0, -1).replaceAll('_', '')); } catch { return ABSENT; }
    }
    if (node.kind === K.NullKeyword) return null;
    if (node.kind === K.TrueKeyword) return true;
    if (node.kind === K.FalseKeyword) return false;
    if (this.global(node, 'undefined')) return undefined;
    if (this.global(node, 'Infinity')) return Infinity;
    if (this.global(node, 'NaN')) return NaN;
    if (ts.isVoidExpression(node) && ts.isNumericLiteral(plain(node.expression)) &&
        Number(plain(node.expression).text) === 0) return undefined;
    if (ts.isPrefixUnaryExpression(node)) {
      const operand = plain(node.operand);
      if (node.operator === K.ExclamationToken && ts.isNumericLiteral(operand) &&
          [0, 1].includes(Number(operand.text))) return !Number(operand.text);
      if (node.operator === K.MinusToken) {
        const v = this.atom(operand);
        if (typeof v === 'number' || typeof v === 'bigint') return -v;
      }
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === K.SlashToken) {
      const a = this.atom(node.left), b = this.atom(node.right);
      if ((a === 1 || a === -1) && same(b, 0)) return a / b;
    }
    return ABSENT;
  }
  constant(given) {
    const node = plain(given);
    if (!node) return ABSENT;
    if (this.constants.has(node)) return this.constants.get(node);
    const value = this.constantInner(node);
    this.constants.set(node, value);
    return value;
  }
  constantInner(node) {
    const atom = this.atom(node);
    if (atom !== ABSENT) return atom;
    if (ts.isConditionalExpression(node)) {
      const test = this.constant(node.condition);
      if (test === ABSENT) return ABSENT;
      return this.constant(test ? node.whenTrue : node.whenFalse);
    }
    if (ts.isPrefixUnaryExpression(node)) {
      const v = this.constant(node.operand);
      if (v === ABSENT) return ABSENT;
      try {
        switch (node.operator) {
          case K.ExclamationToken: return !v;
          case K.PlusToken: return +v;
          case K.MinusToken: return -v;
          case K.TildeToken: return ~v;
        }
      } catch {}
      return ABSENT;
    }
    if (ts.isTypeOfExpression(node)) {
      const v = this.constant(node.expression);
      return v === ABSENT ? ABSENT : typeof v;
    }
    if (ts.isVoidExpression(node)) {
      return this.constant(node.expression) === ABSENT ? ABSENT : undefined;
    }
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      const a = this.constant(node.left);
      if (a === ABSENT) return ABSENT;
      if (op === K.AmpersandAmpersandToken && !a) return a;
      if (op === K.BarBarToken && a) return a;
      if (op === K.QuestionQuestionToken && a != null) return a;
      const b = this.constant(node.right);
      if (b === ABSENT) return ABSENT;
      try {
        switch (op) {
          case K.AmpersandAmpersandToken:
          case K.BarBarToken:
          case K.QuestionQuestionToken: return b;
          case K.PlusToken: return a + b;
          case K.MinusToken: return a - b;
          case K.AsteriskToken: return a * b;
          case K.SlashToken: return a / b;
          case K.PercentToken: return a % b;
          case K.AsteriskAsteriskToken: return a ** b;
          case K.LessThanLessThanToken: return a << b;
          case K.GreaterThanGreaterThanToken: return a >> b;
          case K.GreaterThanGreaterThanGreaterThanToken: return a >>> b;
          case K.AmpersandToken: return a & b;
          case K.BarToken: return a | b;
          case K.CaretToken: return a ^ b;
          case K.EqualsEqualsToken: return a == b;
          case K.ExclamationEqualsToken: return a != b;
          case K.EqualsEqualsEqualsToken: return a === b;
          case K.ExclamationEqualsEqualsToken: return a !== b;
          case K.LessThanToken: return a < b;
          case K.LessThanEqualsToken: return a <= b;
          case K.GreaterThanToken: return a > b;
          case K.GreaterThanEqualsToken: return a >= b;
        }
      } catch {}
    }
    return ABSENT;
  }
  initialized(node) {
    const symbol = this.symbol(node);
    if (!symbol || this.facts.idOf(symbol) === null) return false;
    const examined = this.facts.examine(symbol);
    if (examined.refused.length) return false;
    const decls = declarationsIn(symbol, this.file);
    if (!decls.length) return false;
    return decls.some(decl => {
      let root = decl;
      while (ts.isBindingElement(root)) root = root.parent.parent;
      if (outerFunction(root) !== outerFunction(node)) return false;
      if (ts.isParameter(root)) return root.parent.body && node.pos >= root.parent.body.pos;
      if (ts.isFunctionDeclaration(root)) return true;
      if (ts.isVariableDeclaration(root)) {
        if (ts.isCatchClause(root.parent)) return node.pos >= root.parent.block.pos;
        if (declarationListKind(root.parent) === 'var') return true;
      }
      if (root.end > node.getStart(this.file, false)) return false;
      // Text order alone is insufficient across switch cases or the RHS of for-of/in.
      if (ts.isVariableDeclaration(root)) {
        const holder=root.parent.parent;
        if (ts.isForOfStatement(holder) || ts.isForInStatement(holder)) return containsNode(holder.statement,node);
        if (ts.isForStatement(holder)) return !containsNode(holder.initializer,node) ||
          root.end <= node.getStart(this.file,false);
        root=holder;
      }
      const list=root.parent?.statements;
      if (!list) return false;
      let child=node;
      while(child && child.parent!==root.parent) child=child.parent;
      return Boolean(child && list.indexOf(child)>list.indexOf(root));
    });
  }
  pure(given) {
    const node = plain(given);
    if (!node) return true;
    if (this.pureCache.has(node)) return this.pureCache.get(node);
    const result = !hasTopAwait(node) && this.pureInner(node);
    this.pureCache.set(node, result);
    return result;
  }
  pureInner(node) {
    if (this.atom(node) !== ABSENT) return true;
    if (ts.isIdentifier(node)) return this.initialized(node);
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isRegularExpressionLiteral(node)) return true;
    if (ts.isArrayLiteralExpression(node)) return node.elements.every(e =>
      e.kind === K.OmittedExpression || (!ts.isSpreadElement(e) && this.pure(e)));
    if (ts.isObjectLiteralExpression(node)) return node.properties.every(p => {
      if (p.name && ts.isComputedPropertyName(p.name) && this.constant(p.name.expression) === ABSENT) return false;
      if (ts.isPropertyAssignment(p)) return this.pure(p.initializer);
      if (ts.isShorthandPropertyAssignment(p)) return !p.objectAssignmentInitializer && this.initialized(p.name);
      return ts.isMethodDeclaration(p) || ts.isGetAccessorDeclaration(p) || ts.isSetAccessorDeclaration(p);
    });
    if (ts.isConditionalExpression(node)) return this.pure(node.condition) && this.pure(node.whenTrue) && this.pure(node.whenFalse);
    if (ts.isTypeOfExpression(node) || ts.isVoidExpression(node)) return this.pure(node.expression);
    if (ts.isPrefixUnaryExpression(node) && node.operator === K.ExclamationToken) return this.pure(node.operand);
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      if (LOGICAL.has(op) || [K.CommaToken, K.EqualsEqualsEqualsToken, K.ExclamationEqualsEqualsToken].includes(op)) {
        return this.pure(node.left) && this.pure(node.right);
      }
    }
    return this.constant(node) !== ABSENT;
  }
}

function directiveCount(statements) {
  let n = 0;
  while (n < statements.length && ts.isExpressionStatement(statements[n]) &&
         ts.isStringLiteral(statements[n].expression)) n++;
  return n;
}

function moduleParts(file) {
  const body = [], requests = [], exports = [];
  for (const node of file.statements) {
    if (ts.isImportDeclaration(node)) requests.push(node);
    else if (ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier) requests.push(node);
      else exports.push(...node.exportClause?.elements ?? []);
    } else body.push(node);
  }
  return { body, requests, exports };
}

export class RecompileComparison {
  constructor(before, after, options = {}) {
    this.a = new Side(before, 0);
    this.b = new Side(after, 1);
    this.options = options;
    if(options.sourceType!==undefined && options.sourceType!=='module') {
      throw new TypeError('source comparison supports strict ESM modules');
    }
    this.forward = new Map();
    this.reverse = new Map();
    this.log = [];
    this.counts = Object.create(null);
    this.countLog = [];
    this.renames = new Map();
    this.renameLog = [];
    this.loweredExports = new Set();
    this.afterExports = moduleParts(this.b.file).exports;
  }
  fail(message, a, b) {
    throw new RecompileDifference(message, a, b, this.a.file, this.b.file);
  }
  checkpoint() { return [this.log.length, this.countLog.length, this.renameLog.length]; }
  restore([bindings, counts, renames]) {
    while (this.log.length > bindings) {
      const [a,b] = this.log.pop(); this.forward.delete(a); this.reverse.delete(b);
    }
    while (this.countLog.length > counts) {
      const name = this.countLog.pop();
      if (--this.counts[name] === 0) delete this.counts[name];
    }
    while (this.renameLog.length > renames) this.renames.delete(this.renameLog.pop());
  }
  rule(name) {
    if (this.options.disabledRules?.includes(name)) return false;
    this.counts[name] = (this.counts[name] ?? 0) + 1;
    this.countLog.push(name);
    return true;
  }
  identifier(a, b) {
    if (isPropertyName(a) || isPropertyName(b) || ts.isPrivateIdentifier(a) || ts.isPrivateIdentifier(b)) {
      if (a.text !== b.text || isPropertyName(a) !== isPropertyName(b)) this.fail('a property or label changed', a, b);
      return;
    }
    const sa = this.a.symbol(a), sb = this.b.symbol(b);
    const ia = this.a.facts.idOf(sa), ib = this.b.facts.idOf(sb);
    if (ia === null || ib === null) {
      if (ia !== ib || a.text !== b.text) this.fail('an unbound or special name changed', a, b);
      const ra = this.a.ref(a), rb = this.b.ref(b);
      if (ra.special !== rb.special) this.fail('a special binding changed', a, b);
      return;
    }
    if ((this.forward.has(sa) && this.forward.get(sa) !== sb) ||
        (this.reverse.has(sb) && this.reverse.get(sb) !== sa)) this.fail('binding correspondence is inconsistent', a, b);
    if (!this.forward.has(sa)) {
      this.forward.set(sa,sb); this.reverse.set(sb,sa); this.log.push([sa,sb]);
    }
    if (a.text === b.text) return;
    const da = declarationsIn(sa, this.a.file), db = declarationsIn(sb, this.b.file);
    if (!da.length || !db.length || da.some(d => scopeOf(d) === this.a.file) ||
        db.some(d => scopeOf(d) === this.b.file)) this.fail('a top-level binding changed its name', a, b);
    if (this.a.facts.examine(sa).refused.length || this.b.facts.examine(sb).refused.length) {
      this.fail('renaming needs an established binding on both sides', a, b);
    }
    if (!this.renames.has(sa)) {
      if (!this.rule('nested-binding-rename')) this.fail('nested binding renaming is disabled', a, b);
      const functions = da.some(d => ts.isFunctionDeclaration(d) || ts.isFunctionExpression(d) ||
        ((ts.isVariableDeclaration(d) || ts.isParameter(d) || ts.isBindingElement(d)) && d.initializer &&
         (ts.isArrowFunction(plain(d.initializer)) ||
          (ts.isFunctionExpression(plain(d.initializer)) && !plain(d.initializer).name))));
      this.renames.set(sa, { before:a.text, after:b.text, functionName:functions });
      this.renameLog.push(sa);
    }
  }
  compare(a, b, context = {}) {
    a = plain(a); b = plain(b);
    if (!a || !b) {
      if (a !== b) this.fail('a syntax field was added or removed', a, b);
      return;
    }
    const point = this.checkpoint();
    try { return this.basic(a,b,context); }
    catch (error) {
      if (!(error instanceof RecompileDifference)) throw error;
      this.restore(point);
      for (const [name, replacement] of this.rewrites(a,b,context)) {
        const attempt = this.checkpoint();
        if (!this.rule(name)) continue;
        try { this.compare(replacement,b,context); return; }
        catch (next) {
          this.restore(attempt);
          if (!(next instanceof RecompileDifference)) throw next;
        }
      }
      throw error;
    }
  }
  *rewrites(a,b,context) {
    if (ts.isConditionalExpression(a)) {
      const value = this.a.constant(a.condition);
      if (value !== ABSENT) {
        const dropped = value ? a.whenFalse : a.whenTrue;
        if (!hasTopAwait(a.condition) && !hasTopAwait(dropped)) yield ['constant-conditional',value ? a.whenTrue : a.whenFalse];
      }
    }
    if (ts.isBinaryExpression(a) && LOGICAL.has(a.operatorToken.kind)) {
      const op = a.operatorToken.kind, value = this.a.constant(a.left);
      if (value !== ABSENT) {
        const left = op === K.AmpersandAmpersandToken ? !value :
          op === K.BarBarToken ? Boolean(value) : value != null;
        if ((!left && !hasTopAwait(a.left)) || (left && !hasTopAwait(a.right))) {
          yield ['constant-logical',left ? a.left : a.right];
        }
      }
      if (context.truth) {
        const right = this.a.constant(a.right);
        if (right !== ABSENT && !hasTopAwait(a.right) && ((op === K.AmpersandAmpersandToken && right) ||
            (op === K.BarBarToken && !right))) yield ['constant-test-operand',a.left];
      }
      if (context.unused && this.a.pure(a.right)) yield ['unused-right-operand',a.left];
    }
  }
  basic(a,b,context) {
    if ((ts.isTemplateLiteralToken(a) && taggedToken(a)) ||
        (ts.isTemplateLiteralToken(b) && taggedToken(b))) {
      if (a.kind!==b.kind || a.getText(this.a.file)!==b.getText(this.b.file)) {
        this.fail('tagged-template raw text changed',a,b);
      }
      return;
    }
    const av = this.a.atom(a), bv = this.b.atom(b);
    if (av !== ABSENT && bv !== ABSENT) {
      if (!same(av,bv)) this.fail('a literal value changed',a,b);
      return;
    }
    if (ts.isTemplateExpression(a) && !ts.isTaggedTemplateExpression(a.parent) &&
        this.template(a,b)) return;
    if (ts.isExportAssignment(a) && ts.isVariableStatement(b) && this.defaultExport(a,b)) return;
    if (a.kind !== b.kind) {
      if (this.blockFunction(a,b,context)) return;
      this.fail('the syntax tree changed from '+kindName(a)+' to '+kindName(b),a,b);
    }
    if (ts.isIdentifier(a) || ts.isPrivateIdentifier(a)) return this.identifier(a,b);
    if (ts.isShorthandPropertyAssignment(a) && a.name.text!==b.name.text) {
      this.fail('a shorthand property key changed',a.name,b.name);
    }
    if (ts.isBindingElement(a) && ts.isObjectBindingPattern(a.parent) &&
        !a.propertyName && !a.dotDotDotToken && ts.isIdentifier(a.name) &&
        a.name.text!==b.name.text) {
      this.fail('a shorthand destructuring key changed',a.name,b.name);
    }
    if (ts.isRegularExpressionLiteral(a)) {
      if (a.text !== b.text) this.fail('regular-expression source changed',a,b);
      return;
    }
    if (ts.isTemplateLiteralToken(a) || ts.isNoSubstitutionTemplateLiteral(a)) {
      if (cooked(a) !== cooked(b)) {
        this.fail('template spelling or raw text changed',a,b);
      }
      return;
    }
    if (ts.isVariableDeclarationList(a) && declarationListKind(a) !== declarationListKind(b)) {
      this.fail('variable declaration kind changed',a,b);
    }
    if ((a.flags & ts.NodeFlags.OptionalChain) !== (b.flags & ts.NodeFlags.OptionalChain)) {
      this.fail('optional-chain grouping changed',a,b);
    }
    for (const field of ['operator','keywordToken','isTypeOnly','isExportEquals']) {
      if (a[field] !== b[field]) this.fail(field+' changed',a,b);
    }
    if (ts.isIfStatement(a) && this.deadBranch(a,b)) return;
    if (ts.isExpressionStatement(a) && this.unusedConditional(a,b)) return;
    if (ts.isVariableDeclarationList(a) && this.varDeclarations(a,b)) return;
    const ac=[],bc=[];
    ts.forEachChild(a, n => { ac.push(n); });
    ts.forEachChild(b, n => { bc.push(n); });
    if (ts.isSourceFile(a) || ts.isBlock(a) || ts.isCaseBlock(a)) {
      if (ts.isCaseBlock(a)) return this.list(a.clauses,b.clauses,{});
      if(ts.isBlock(a) && this.blockFunctionLists(a,b)) return;
      const prologue=ts.isSourceFile(a) || (isFunctionLike(a.parent) &&
        !ts.isClassStaticBlockDeclaration(a.parent) && a.parent.body===a);
      const na = prologue?directiveCount(a.statements):0, nb = prologue?directiveCount(b.statements):0;
      if (na !== nb) this.fail('directive prologue changed',a,b);
      for (let i=0;i<na;i++) this.compare(a.statements[i],b.statements[i],{directive:true});
      return this.list(a.statements.slice(na),b.statements.slice(nb),{statementList:true,
        block:a, afterBlock:b, offset:na});
    }
    if (ts.isCaseClause(a) || ts.isDefaultClause(a)) {
      if (ts.isCaseClause(a)) this.compare(a.expression,b.expression);
      return this.list(a.statements,b.statements,{statementList:true,block:a,afterBlock:b});
    }
    if (ac.length !== bc.length) this.fail('syntax child count changed',a,b);
    for (let i=0;i<ac.length;i++) {
      const af = fieldOf(a,ac[i]), bf = fieldOf(b,bc[i]);
      if (af.field !== bf.field || af.index !== bf.index || af.count !== bf.count) {
        this.fail('syntax child grouping changed',ac[i],bc[i]);
      }
      const truth = (['expression','condition'].includes(af.field) &&
        (ts.isIfStatement(a) || ts.isWhileStatement(a) || ts.isDoStatement(a) ||
         ts.isForStatement(a) || ts.isConditionalExpression(a))) ||
        (ts.isPrefixUnaryExpression(a) && a.operator === K.ExclamationToken) ||
        (context.truth && ts.isBinaryExpression(a) &&
         (a.operatorToken.kind===K.AmpersandAmpersandToken || a.operatorToken.kind===K.BarBarToken ||
          (a.operatorToken.kind===K.QuestionQuestionToken && af.field==='right')));
      const unused = ts.isExpressionStatement(a);
      this.compare(ac[i],bc[i],{truth,unused});
    }
  }
  templateParts(side,node) {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      return {strings:[cooked(node)],expressions:[],folded:0};
    }
    if (!ts.isTemplateExpression(node) || ts.isTaggedTemplateExpression(node.parent)) return null;
    const strings=[],expressions=[];
    let text=cooked(node.head),folded=0;
    if(text===undefined) return null;
    for(const span of node.templateSpans) {
      const literal=cooked(span.literal);
      if(literal===undefined) return null;
      const value=side.constant(span.expression);
      if(value!==ABSENT && !hasTopAwait(span.expression)) {text+=String(value)+literal;folded++;}
      else {strings.push(text);expressions.push(span.expression);text=literal;}
    }
    strings.push(text);
    return {strings,expressions,folded};
  }
  template(a,b) {
    const left=this.templateParts(this.a,a),right=this.templateParts(this.b,b);
    if(!left || !right || !left.folded || left.strings.length!==right.strings.length ||
       left.strings.some((v,i)=>v!==right.strings[i]) ||
       left.expressions.length!==right.expressions.length) return false;
    const point=this.checkpoint();
    try {
      this.list(left.expressions,right.expressions,{});
      if(!this.rule('constant-template')) {this.restore(point);return false;}
      return true;
    } catch(error) {
      this.restore(point);
      if(!(error instanceof RecompileDifference)) throw error;
      return false;
    }
  }
  defaultExport(a,b) {
    if(a.isExportEquals || this.options.allowDefaultExportLowering!==true ||
       declarationListKind(b.declarationList)!=='var' || b.modifiers?.length ||
       b.declarationList.declarations.length!==1) return false;
    const expression=plain(a.expression),declaration=b.declarationList.declarations[0];
    if(ts.isFunctionExpression(expression) || ts.isArrowFunction(expression) ||
       ts.isClassExpression(expression) || !ts.isIdentifier(declaration.name) ||
       !declaration.initializer) return false;
    const exports=this.afterExports.filter(e=>e.name.text==='default');
    if(exports.length!==1 || !exports[0].propertyName ||
       !ts.isIdentifier(exports[0].propertyName) ||
       exports[0].propertyName.text!==declaration.name.text || exports[0].isTypeOnly) return false;
    const symbol=this.b.symbol(declaration.name),examined=this.b.facts.examine(symbol);
    if(examined.refused.length || examined.nodes.length!==2 ||
       examined.nodes.some(n=>n!==declaration.name && n!==exports[0].propertyName)) return false;
    this.compare(expression,declaration.initializer);
    if(!this.rule('default-export-lowering')) return false;
    this.loweredExports.add(exports[0]);
    return true;
  }
  list(a,b,context) {
    let i=0,j=0;
    while(i<a.length || j<b.length) {
      const point=this.checkpoint();
      if(i<a.length && j<b.length) {
        try { this.compare(a[i],b[j],{...context,index:i}); i++; j++; continue; }
        catch(error) {
          this.restore(point);
          if(!(error instanceof RecompileDifference)) throw error;
          if(!context.statementList || !this.removable(this.a,a[i])) throw error;
        }
      }
      if(context.statementList && i<a.length && this.removable(this.a,a[i]) &&
         this.rule(ts.isEmptyStatement(a[i])?'empty-statement':'unused-statement')) {i++;continue;}
      if(context.statementList && j<b.length && ts.isEmptyStatement(b[j]) && this.rule('empty-statement')) {j++;continue;}
      this.fail('statement sequence changed',a[i],b[j]);
    }
  }
  removable(side,node) {
    return ts.isEmptyStatement(node) || (ts.isExpressionStatement(node) && side.pure(node.expression));
  }
  deadBranch(a,b) {
    const value=this.a.constant(a.expression);
    if(value===ABSENT || !same(value,this.b.constant(b.expression))) return false;
    const dropped=value?a.elseStatement:a.thenStatement, other=value?b.elseStatement:b.thenStatement;
    const empty=other && (ts.isEmptyStatement(other) || (ts.isBlock(other) && !other.statements.length));
    if(!dropped || !empty || hasTopAwait(dropped) || hasHoistedOrSwitch(dropped) ||
       !this.rule('empty-dead-if')) return false;
    this.compare(a.expression,b.expression,{truth:true});
    this.compare(value?a.thenStatement:a.elseStatement,value?b.thenStatement:b.elseStatement);
    return true;
  }
  unusedConditional(a,b) {
    const left=plain(a.expression),right=plain(b.expression);
    if(!ts.isConditionalExpression(left) || !ts.isBinaryExpression(right)) return false;
    if(right.operatorToken.kind===K.AmpersandAmpersandToken &&
       this.a.atom(left.whenFalse)===undefined && this.rule('unused-conditional-and')) {
      this.compare(left.condition,right.left);this.compare(left.whenTrue,right.right);return true;
    }
    if(right.operatorToken.kind===K.BarBarToken && this.a.pure(left.whenTrue) &&
       this.rule('unused-conditional-or')) {
      this.compare(left.condition,right.left);this.compare(left.whenFalse,right.right);return true;
    }
    return false;
  }
  blockFunctionLists(a,b) {
    if((isFunctionLike(a.parent) && a.parent.body===a) || !b.statements.length) return false;
    const functions=a.statements.filter(n=>ts.isFunctionDeclaration(n) &&
      n.name && !n.asteriskToken && !n.modifiers?.length);
    if(!functions.length || b.statements.length<functions.length ||
       !ts.isVariableStatement(b.statements[0])) return false;
    const point=this.checkpoint();
    try {
      for(let i=0;i<functions.length;i++) {
        if(!this.blockFunction(functions[i],b.statements[i],
            {statementList:true,index:0,offset:0,block:a,afterBlock:b})) {
          this.restore(point);return false;
        }
      }
      const held=new Set(functions);
      this.list(a.statements.filter(n=>!held.has(n)),b.statements.slice(functions.length),
        {statementList:true,block:a,afterBlock:b,offset:functions.length});
      return true;
    } catch(error) {
      this.restore(point);
      if(!(error instanceof RecompileDifference)) throw error;
      return false;
    }
  }
  blockFunction(a,b,context) {
    if(!ts.isFunctionDeclaration(a) || !ts.isVariableStatement(b) || !context.statementList ||
       context.index!==0 || context.offset || !ts.isBlock(context.block) ||
       (isFunctionLike(context.block.parent) && context.block.parent.body===context.block) ||
       a.asteriskToken || a.modifiers?.length || declarationListKind(b.declarationList)!=='let' ||
       b.declarationList.declarations.length!==1 || b.modifiers?.length) return false;
    const declaration=b.declarationList.declarations[0],fn=plain(declaration.initializer);
    if(!a.name || !ts.isIdentifier(declaration.name) || !fn || !ts.isFunctionExpression(fn) ||
       fn.name || fn.asteriskToken || fn.modifiers?.length || !this.rule('block-function')) return false;
    this.identifier(a.name,declaration.name);this.list(a.parameters,fn.parameters,{});
    this.compare(a.body,fn.body);return true;
  }
  varDeclarations(a,b) {
    if(declarationListKind(a)!=='var' || declarationListKind(b)!=='var' ||
       !ts.isVariableStatement(a.parent) || !ts.isVariableStatement(b.parent) ||
       a.parent.modifiers?.length || b.parent.modifiers?.length ||
       a.declarations.length===b.declarations.length) return false;
    let i=0,j=0;
    while(i<a.declarations.length && j<b.declarations.length) {
      const point=this.checkpoint();
      try {this.compare(a.declarations[i],b.declarations[j]);i++;j++;continue;}
      catch(error) {
        this.restore(point);
        if(!(error instanceof RecompileDifference)) throw error;
        const dest=b.declarations[j];
        const count=ts.isObjectBindingPattern(dest.name)?dest.name.elements.length:0;
        if(count<2 || i+count>a.declarations.length ||
           !this.destructuringGroup(a.declarations.slice(i,i+count),dest)) throw error;
        i+=count;j++;
      }
    }
    if(i!==a.declarations.length || j!==b.declarations.length) {
      this.fail('variable declaration sequence changed',a.declarations[i],b.declarations[j]);
    }
    return true;
  }
  destructuringGroup(left,dest) {
    const base=plain(dest.initializer);
    if(!ts.isObjectBindingPattern(dest.name) || !base || !ts.isIdentifier(base) ||
       dest.name.elements.length!==left.length) return false;
    const reads=left.map(d=>plain(d.initializer));
    if(!left.every(d=>ts.isIdentifier(d.name)) ||
       !reads.every(r=>r && ts.isPropertyAccessExpression(r) && !r.questionDotToken &&
         ts.isIdentifier(plain(r.expression)))) return false;
    const source=plain(reads[0].expression),symbol=this.a.symbol(source);
    if(!symbol || this.a.facts.idOf(symbol)===null || reads.some(r=>this.a.symbol(plain(r.expression))!==symbol)) return false;
    const safe=(side,sym)=>{
      if(!sym || side.facts.idOf(sym)===null) return false;
      const decls=declarationsIn(sym,side.file);
      if(decls.length!==1 || !ts.isVariableDeclaration(decls[0]) || !ts.isIdentifier(decls[0].name)) return false;
      const e=side.facts.examine(sym);
      return !e.refused.length && e.occurrences.every(o=>!o.roles.includes('write'));
    };
    if(!safe(this.a,symbol) || !safe(this.b,this.b.symbol(base))) return false;
    for(let i=0;i<dest.name.elements.length;i++) {
      const e=dest.name.elements[i],key=e.propertyName??e.name;
      if(e.dotDotDotToken || e.initializer || !ts.isIdentifier(e.name) || !ts.isIdentifier(key) ||
         key.text!==reads[i].name.text) return false;
    }
    if(!this.rule('destructuring-merge')) return false;
    this.identifier(source,base);
    for(let i=0;i<left.length;i++) this.identifier(left[i].name,dest.name.elements[i].name);
    return true;
  }
  run() {
    const a=moduleParts(this.a.file),b=moduleParts(this.b.file);
    this.list(a.requests,b.requests,{});
    const sort=items=>[...items].sort((x,y)=>x.name.text.localeCompare(y.name.text));
    const na=directiveCount(a.body),nb=directiveCount(b.body);
    if(na!==nb) this.fail('module directive prologue changed',a.body[0],b.body[0]);
    for(let i=0;i<na;i++)this.compare(a.body[i],b.body[i],{directive:true});
    this.list(a.body.slice(na),b.body.slice(nb),{statementList:true,block:this.a.file,afterBlock:this.b.file,offset:na});
    this.list(sort(a.exports),sort(b.exports.filter(e=>!this.loweredExports.has(e))),{});
    return {rules:{...this.counts},renamedBindings:this.renames.size,
      changedFunctionNames:[...this.renames.values()].filter(r=>r.functionName).length};
  }
}

export function compareModule(before,after,options={}) {
  return new RecompileComparison(before,after,options).run();
}


function requestTarget(from,spec,names,resolve) {
  if(resolve) {
    const target=resolve(from,spec);
    return names.has(target)?target:null;
  }
  const target=spec.startsWith('/')?posix.normalize(spec):
    posix.normalize(posix.join(posix.dirname(from),spec));
  if(names.has(target)) return target;
  if(!posix.extname(target) && names.has(target+'.js')) return target+'.js';
  return null;
}

// Resolve all incoming static and literal synchronous-require edges before accepting a
// default-export lowering. Dynamic imports wait for evaluation; computed requires are counted.
export function compareGraph(records,options={}) {
  if(options.sourceType!==undefined && options.sourceType!=='module') {
    throw new TypeError('source comparison supports strict ESM modules');
  }
  if(!Array.isArray(records) || !records.length) throw new TypeError('comparison needs source modules');
  const names=new Set();
  for(const row of records) {
    if(!row || typeof row.name!=='string' || !row.name.startsWith('/') ||
       typeof row.before!=='string' || typeof row.after!=='string' || names.has(row.name)) {
      throw new TypeError('comparison modules need unique absolute names and source texts');
    }
    names.add(row.name);
  }
  const incoming=new Set();
  let computedRequires=0;
  for(const [index,row]of records.entries()) {
    const file=parse({index,name:row.name,text:row.before});
    walk(file,node=>{
      let spec;
      if(ts.isImportDeclaration(node) || (ts.isExportDeclaration(node) && node.moduleSpecifier)) {
        spec=node.moduleSpecifier.text;
      } else if(ts.isCallExpression(node)) {
        const callee=plain(node.expression);
        const require=ts.isIdentifier(callee) && callee.text==='require' ||
          ts.isPropertyAccessExpression(callee) && callee.name.text==='require' ||
          ts.isElementAccessExpression(callee) && ts.isStringLiteral(plain(callee.argumentExpression)) &&
            plain(callee.argumentExpression).text==='require';
        if(!require) return;
        const argument=plain(node.arguments[0]);
        if(node.arguments.length===1 && argument &&
           (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument))) spec=cooked(argument);
        else {computedRequires++;return;}
      } else return;
      const target=requestTarget(row.name,spec,names,options.resolve);
      if(target) incoming.add(target);
    });
  }
  const modules=[];
  const rules=Object.create(null);
  let renamedBindings=0,changedFunctionNames=0;
  for(const row of records) {
    let result;
    try {
      result=compareModule(row.before,row.after,{
        allowDefaultExportLowering:!incoming.has(row.name),
        disabledRules:options.disabledRules,
      });
    } catch(error) {
      error.module=row.name;
      throw error;
    }
    modules.push({name:row.name,...result});
    renamedBindings+=result.renamedBindings;
    changedFunctionNames+=result.changedFunctionNames;
    for(const [name,count]of Object.entries(result.rules)) rules[name]=(rules[name]??0)+count;
  }
  return {modules,rules:{...rules},renamedBindings,changedFunctionNames,computedRequires};
}
