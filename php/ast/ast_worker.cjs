#!/usr/bin/env node
'use strict';
const fs = require('fs');
const acorn = require('./acorn.cjs');
const MagicString = require('./magic-string.cjs.cjs');
const reWithThis = /[\s\{\}\;]?with\s*\(\s*this\s*\)/g;
function astRewriteInJs (code, acorn, MagicString, sourceType = 'script') {
    // 快速跳过：不含任何改写目标时无需启动 acorn。
    // 注意用 'eval' 而非 'eval('：别名形态 var e = eval; e('x') 不含 'eval('，
    // 漏判会跳过别名收集（Rust 版 rewrite.rs 同此修复）。
    const scopeNames = ['location', 'window', 'self', 'globalThis', 'document', 'parent', 'top']
    if (!code.includes('this') && !code.includes('eval')
        && scopeNames.every(n => !code.includes(n))) return code
    let ast
    try {
      ast = acorn.parse(code, {
        ecmaVersion: 'latest',
        // sourceType 'module'：ES module 代码（含 import/export）不能包 with，
        // 由 refactorJsScopeCode 检测 module 语法后传入。module 顶层 this 为
        // undefined，this 改写无副作用（求值恒走 this 分支）。
        sourceType,
        allowReturnOutsideFunction: true
      })
    } catch {
      // 非标准/损坏的 JS：回退到正则 with(this) 改写，至少覆盖最常见的场景
      return code.replace(reWithThis, ' with(this === self ? __self__ : this)')
    }
    const ms = new MagicString(code)
    // 作用域判定的保守近似（acorn 核心无语义分析，oxc 的符号解析不可用）：
    // 先扫描全代码收集所有绑定名（var/let/const 声明、函数/类声明、函数参数），
    // 引用命中集合即视为绑定、不改写。
    // 与 oxc 符号级判定的偏差：跨作用域同名（如 A 函数内 var window、B 函数内
    // 引用 window）时 oxc 会改写、这里不改写——保守方向，少改写不破坏行为。
    const boundNames = new Set()
    {
      const collectBindings = node => {
        if (!node || typeof node !== 'object') return
        if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier') {
          boundNames.add(node.id.name)
        } else if (node.type === 'FunctionDeclaration' && node.id) {
          boundNames.add(node.id.name)
        } else if (node.type === 'ClassDeclaration' && node.id) {
          boundNames.add(node.id.name)
        }
        // 函数参数与函数 id 是并列关系，不能进 else-if 链
        // （FunctionDeclaration 会先命中 id 分支，参数会被漏收）
        if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression'
            || node.type === 'ArrowFunctionExpression') && node.params) {
          for (const p of node.params) {
            if (p.type === 'Identifier') boundNames.add(p.name)
          }
        }
        for (const key of Object.keys(node)) {
          if (key === 'type' || key === 'start' || key === 'end') continue
          const val = node[key]
          if (Array.isArray(val)) {
            for (const child of val) collectBindings(child)
          } else if (val && typeof val === 'object' && val.type) {
            collectBindings(val)
          }
        }
      }
      collectBindings(ast)
    }
    // 必须用 null 原型：普通对象字面量会把 node.name === 'constructor' 查到
    // Object.prototype.constructor（truthy 非字符串），改写时 overwrite 崩溃
    const scopeReplacements = Object.assign(Object.create(null), { location: '__location__', window: '__window__', self: '__self__', globalThis: '__globalThis__', document: '__document__', parent: '__parent__', top: '__top__' })
    const indirectEvalObjects = ['window', 'globalThis', 'top', 'self', 'parent']
    const isGlobalRef = id => !boundNames.has(id.name)
    // 表达式是否为可静态判定的 eval（裸全局 eval 或 window.eval 等成员形式），
    // 供 callee / var init / 赋值右值三处共用
    const isEvalExpr = e => (e.type === 'Identifier' && e.name === 'eval' && isGlobalRef(e))
      || (e.type === 'MemberExpression' && !e.computed
          && e.property.type === 'Identifier' && e.property.name === 'eval'
          && e.object.type === 'Identifier'
          && indirectEvalObjects.includes(e.object.name) && isGlobalRef(e.object))
    // eval 别名收集：root 级 var/let/const e = eval 或 e2 = eval 赋值；
    // 顶层判定用「祖先链无函数边界」近似 root 作用域
    const hasFunctionBoundary = ancestors => ancestors.some(n =>
      n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression')
    const evalAliases = new Set()
    const pendingAliasCalls = []
    const wrapFirstArg = node => {
      const arg = node.arguments[0]
      if (!arg || arg.type === 'SpreadElement') return
      ms.appendLeft(arg.start, '__rewrite_js__(')
      ms.appendRight(arg.end, ')')
    }
    const walk = (node, ancestors) => {
      if (!node || typeof node !== 'object') return
      ancestors.push(node)
      if (node.type === 'ThisExpression') {
        ms.overwrite(node.start, node.end, '(this === self ? __self__ : this)')
      } else if (node.type === 'Identifier' && scopeReplacements[node.name]
                 && isGlobalRef(node)) {
        // 父节点是 MemberExpression 且本节点是 property（非表达式位置）时不改写
        const parent = ancestors[ancestors.length - 2]
        const isMemberProperty = parent && parent.type === 'MemberExpression'
          && parent.property === node && !parent.computed
        const isPropertyKey = parent && parent.type === 'Property' && parent.key === node && !parent.computed
        if (!isMemberProperty && !isPropertyKey) {
          ms.overwrite(node.start, node.end, scopeReplacements[node.name])
        }
      } else if (node.type === 'CallExpression') {
        const callee = node.callee
        if (isEvalExpr(callee)) {
          // 直接 eval 与间接 eval（window.eval 等）统一包裹首参
          wrapFirstArg(node)
        } else if (callee.type === 'Identifier' && callee.name !== 'eval'
                   && evalAliases.has(callee.name) && !hasFunctionBoundary(ancestors)) {
          // 别名调用点：记录待定，遍历结束后按 dirty 状态统一解析
          const arg = node.arguments[0]
          if (arg && arg.type !== 'SpreadElement') {
            pendingAliasCalls.push({ name: callee.name, start: arg.start, end: arg.end })
          }
        }
      } else if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init
                 && !hasFunctionBoundary(ancestors)) {
        const init = node.init
        const isAliasInit = init.type === 'Identifier' && init.name !== 'eval' && evalAliases.has(init.name)
        if (isEvalExpr(init) || isAliasInit) evalAliases.add(node.id.name)
      } else if (node.type === 'AssignmentExpression' && node.operator === '='
                 && node.left.type === 'Identifier') {
        if (isEvalExpr(node.right) && !hasFunctionBoundary(ancestors)) evalAliases.add(node.left.name)
        else if (evalAliases.has(node.left.name)) {
          // 重赋值为非 eval → 作废（清空该名字的全部别名记录，保守）
          evalAliases.delete(node.left.name)
        }
      } else if (node.type === 'UpdateExpression' && node.argument.type === 'Identifier') {
        // e++ / --e 等更新目标写入别名变量 → 作废
        if (evalAliases.has(node.argument.name)) evalAliases.delete(node.argument.name)
      }
      for (const key of Object.keys(node)) {
        if (key === 'type' || key === 'start' || key === 'end') continue
        const val = node[key]
        if (Array.isArray(val)) {
          for (const child of val) walk(child, ancestors)
        } else if (val && typeof val === 'object' && val.type) {
          walk(val, ancestors)
        }
      }
      ancestors.pop()
    }
    walk(ast, [])
    // 别名调用点解析：收集阶段结束后别名集合已定（赋值可能在调用点之后），
    // 但「调用后重赋值作废」顺序信息 acorn 节点上无编号可比，保守处理：
    // 只要名字仍在别名集合中就包裹（赋值收集先于调用点遍历到达时已 delete）。
    for (const { name, start, end } of pendingAliasCalls) {
      if (evalAliases.has(name)) {
        ms.appendLeft(start, '__rewrite_js__(')
        ms.appendRight(end, ')')
      }
    }
    return ms.toString()
  }
let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', function (c) { raw += c; });
process.stdin.on('end', function () {
  try {
    const input = JSON.parse(raw);
    const code = String(input.code || '');
    const sourceType = input.sourceType === 'module' ? 'module' : 'script';
    process.stdout.write(astRewriteInJs(code, acorn, MagicString, sourceType));
  } catch (e) {
    process.stderr.write('AST_WORKER_ERROR: ' + (e && e.stack || e) + '\n');
    process.exit(3);
  }
});