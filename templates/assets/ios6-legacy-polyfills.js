(function(window, document){
  var html5Els = 'article aside figcaption figure footer header hgroup main nav section time'.split(' ');
  var i;
  for (i = 0; i < html5Els.length; i++) {
    try { document.createElement(html5Els[i]); } catch (e) {}
  }

  if (!window.JSON) {
    window.JSON = {
      parse: function(str){ return (new Function('return ' + str))(); },
      stringify: function(obj){ return String(obj); }
    };
  }

  if (!Array.prototype.forEach) {
    Array.prototype.forEach = function(cb, ctx) {
      var j;
      for (j = 0; j < this.length; j++) {
        if (j in this) { cb.call(ctx, this[j], j, this); }
      }
    };
  }

  if (!String.prototype.trim) {
    String.prototype.trim = function(){
      return this.replace(/^\s+|\s+$/g, '');
    };
  }

  if (!window.Promise) {
    (function () {
      function isThenable(value) {
        return value && (typeof value === 'object' || typeof value === 'function') && typeof value.then === 'function';
      }

      function Promise(executor) {
        if (!(this instanceof Promise)) {
          return new Promise(executor);
        }
        var self = this;
        self._state = 0;
        self._value = undefined;
        self._handlers = [];

        function fulfill(value) {
          self._settle(1, value);
        }

        function reject(reason) {
          self._settle(2, reason);
        }

        function resolve(value) {
          if (self._state !== 0) { return; }
          if (value === self) {
            reject(new TypeError('Chaining cycle detected'));
            return;
          }
          if (isThenable(value)) {
            var called = false;
            try {
              value.then(function (next) {
                if (called) { return; }
                called = true;
                resolve(next);
              }, function (reason) {
                if (called) { return; }
                called = true;
                reject(reason);
              });
            } catch (err) {
              if (!called) {
                called = true;
                reject(err);
              }
            }
            return;
          }
          fulfill(value);
        }

        try {
          executor(resolve, reject);
        } catch (err) {
          reject(err);
        }
      }

      Promise.prototype._settle = function (state, value) {
        if (this._state !== 0) { return; }
        this._state = state;
        this._value = value;
        var handlers = this._handlers;
        this._handlers = [];
        for (var i = 0; i < handlers.length; i++) {
          this._dispatch(handlers[i]);
        }
      };

      Promise.prototype._dispatch = function (handler) {
        var self = this;
        setTimeout(function () {
          var callback = self._state === 1 ? handler.onFulfilled : handler.onRejected;
          if (typeof callback !== 'function') {
            if (self._state === 1) { handler.resolve(self._value); }
            else { handler.reject(self._value); }
            return;
          }
          try {
            handler.resolve(callback(self._value));
          } catch (err) {
            handler.reject(err);
          }
        }, 0);
      };

      Promise.prototype.then = function (onFulfilled, onRejected) {
        var self = this;
        return new Promise(function (resolve, reject) {
          var handler = {
            onFulfilled: onFulfilled,
            onRejected: onRejected,
            resolve: resolve,
            reject: reject
          };
          if (self._state === 0) {
            self._handlers.push(handler);
          } else {
            self._dispatch(handler);
          }
        });
      };

      Promise.prototype['catch'] = function (onRejected) {
        return this.then(null, onRejected);
      };

      Promise.resolve = function (value) {
        return new Promise(function (resolve) { resolve(value); });
      };

      Promise.reject = function (reason) {
        return new Promise(function (resolve, reject) { reject(reason); });
      };

      Promise.all = function (values) {
        return new Promise(function (resolve, reject) {
          var results = [];
          var remaining = values.length;
          var i;
          if (remaining === 0) { resolve(results); return; }
          for (i = 0; i < values.length; i++) {
            (function (index) {
              Promise.resolve(values[index]).then(function (value) {
                results[index] = value;
                remaining--;
                if (remaining === 0) { resolve(results); }
              }, reject);
            })(i);
          }
        });
      };

      Promise.race = function (values) {
        return new Promise(function (resolve, reject) {
          for (var i = 0; i < values.length; i++) {
            Promise.resolve(values[i]).then(resolve, reject);
          }
        });
      };

      window.Promise = Promise;
    })();
  }

  if (!window.fetch) {
    window.fetch = function(url, opts){
      opts = opts || {};
      return new window.Promise(function(resolve, reject){
        var xhr = new XMLHttpRequest();
        var headers, h;

        try { xhr.open(opts.method || 'GET', url, true); } catch (e) { reject(e); return; }

        headers = opts.headers;
        if (headers) {
          for (h in headers) {
            if (headers.hasOwnProperty(h)) { xhr.setRequestHeader(h, headers[h]); }
          }
        }

        xhr.onreadystatechange = function(){
          var status;
          var ok;
          var response;
          if (xhr.readyState !== 4) { return; }

          status = xhr.status === 1223 ? 204 : xhr.status;
          ok = (status >= 200 && status < 300) || (status === 0 && window.location && window.location.protocol === 'file:');

          response = {
            ok: ok,
            status: status,
            statusText: xhr.statusText,
            url: url,
            text: function(){
              return new window.Promise(function(resText){ resText(xhr.responseText); });
            },
            json: function(){
              return new window.Promise(function(resJson, rejJson){
                try { resJson(window.JSON.parse(xhr.responseText)); }
                catch (e2) { rejJson(e2); }
              });
            }
          };

          if (ok) { resolve(response); }
          else { reject(new Error('网络错误(' + status + ')')); }
        };

        xhr.onerror = function(){ reject(new Error('网络错误')); };

        try { xhr.send(opts.body || null); }
        catch (e3) { reject(e3); }
      });
    };
  }
})(window, document);
