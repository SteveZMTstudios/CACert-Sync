const css21Fallback = require('./scripts/postcss-css21-fallback');

module.exports = (ctx) => {
  const isCss21 = ctx && ctx.env === 'css21';
  if (isCss21) {
    return {
      plugins: [
        css21Fallback({ mode: 'css21' }),
      ],
    };
  }
  return {
    plugins: [
      css21Fallback({ mode: 'progressive' }),
      require('autoprefixer')({
        overrideBrowserslist: [
          'safari >= 5',
          'iOS >= 3',
          'Android >= 2.0',
          'ie >= 5',
          'Firefox >= 3.6',
          'Chrome >= 4',
        ],
        flexbox: 'no-2009',
        grid: false,
      }),
    ],
  };
};
