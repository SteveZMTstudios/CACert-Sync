'use strict';

/**
 * PostCSS plugin for CSS 2.1 progressive enhancement & strict CSS 2.1 output.
 * - mode: 'progressive' -> injects solid hex fallbacks before rgba()/gradient declarations.
 * - mode: 'css21' -> strips CSS3-only properties, prefixes, gradients, rgba(), and CSS3 selectors.
 */

const CSS3_ONLY_PROPS = new Set([
  'border-radius',
  'border-image',
  'border-top-left-radius',
  'border-top-right-radius',
  'border-bottom-left-radius',
  'border-bottom-right-radius',
  'box-shadow',
  'text-shadow',
  'transition',
  'transform',
  'opacity',
  'box-sizing',
  'background-size',
  'word-break',
  'overflow-x',
  'overflow-wrap',
  'text-overflow',
  'tap-highlight-color',
  'user-select',
  'appearance',
]);

function rgbToHex(r, g, b) {
  const toHex = (n) => Math.max(0, Math.min(255, Math.round(Number(n)))).toString(16).padStart(2, '0');
  return '#' + toHex(r) + toHex(g) + toHex(b);
}

function extractFallbackHex(value) {
  const rgbaMatch = value.match(/rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,[^)]+\)/i);
  if (rgbaMatch) {
    return rgbToHex(rgbaMatch[1], rgbaMatch[2], rgbaMatch[3]);
  }
  const hexMatch = value.match(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/);
  if (hexMatch) {
    return hexMatch[0].toLowerCase();
  }
  return null;
}

function isCss3Value(val) {
  return /rgba\(|hsla\(|linear-gradient|radial-gradient|-webkit-gradient|-moz-|-webkit-/i.test(val);
}

function hasCss21SelectorOnly(selector) {
  if (!selector) return false;
  return !/(:not\(|:last-child|:nth-child|:nth-of-type|:checked|::)/i.test(selector);
}

module.exports = (opts = {}) => {
  const mode = opts.mode || 'progressive';

  return {
    postcssPlugin: 'postcss-css21-fallback',
    Once(root) {
      if (mode === 'progressive') {
        root.walkRules((rule) => {
          const seenPlain = new Set();
          rule.walkDecls((decl) => {
            const prop = decl.prop.toLowerCase();
            if (prop !== 'background' && prop !== 'background-color' && prop !== 'color' && prop !== 'border-color') {
              return;
            }
            if (!isCss3Value(decl.value)) {
              seenPlain.add(prop);
              return;
            }
            if (!seenPlain.has(prop)) {
              const fallback = extractFallbackHex(decl.value);
              if (fallback) {
                const cloned = decl.cloneBefore({ prop, value: fallback });
                cloned.raws.before = decl.raws.before;
                seenPlain.add(prop);
              }
            }
          });
        });
        return;
      }

      if (mode === 'css21') {
        root.walkAtRules((atRule) => {
          if (atRule.name === 'media' || atRule.name === 'keyframes' || atRule.name === '-webkit-keyframes') {
            atRule.remove();
          }
        });

        root.walkRules((rule) => {
          const keptSelectors = rule.selectors.filter(hasCss21SelectorOnly);
          if (keptSelectors.length === 0) {
            rule.remove();
            return;
          }
          rule.selectors = keptSelectors;

          rule.walkDecls((decl) => {
            const prop = decl.prop.toLowerCase();
            if (prop.startsWith('-') || CSS3_ONLY_PROPS.has(prop)) {
              decl.remove();
              return;
            }
            if (prop === 'font-weight' && /^\s*1000\b/.test(decl.value)) {
              decl.value = 'bold';
            }
            if (prop === 'min-height' && /^\s*auto\b/i.test(decl.value)) {
              decl.value = '0';
            }
            if (isCss3Value(decl.value)) {
              const fallback = extractFallbackHex(decl.value);
              const hasPlainSibling = rule.nodes.some(
                (n) => n.type === 'decl' && n !== decl && n.prop.toLowerCase() === prop && !isCss3Value(n.value)
              );
              if (!hasPlainSibling && fallback && (prop === 'background' || prop === 'background-color' || prop === 'color')) {
                decl.value = fallback;
              } else {
                decl.remove();
              }
            }
          });

          if (rule.nodes.length === 0) {
            rule.remove();
          }
        });
      }
    },
  };
};

module.exports.postcss = true;
