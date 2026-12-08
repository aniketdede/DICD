/**
 * DICD browser SDK (M2 - Krishna, feat/sdk)
 * Follows CONTRACTS.md v1.1 (section 1 events, section 2.1 headers).
 *
 * Used by host/index.html like this:
 *     var sdk = new DICD({ apiBase: "", sessionId: sid, batchSize: 20,
 *                          flushMs: 2500, onDecision: function (d) { ... } });
 *     sdk.start();      // begin watching
 *     sdk.stop();       // send what is left, stop watching
 *
 * Watches keydown, keyup, mousemove, click, scroll, paste, focus, blur.
 * Sends batches to POST {apiBase}/api/v1/events every flushMs (2500) or batchSize (20) events.
 * The typed character is never stored - only a category.
 * A failed send is skipped silently and never breaks the page.
 */
(function () {
  'use strict';

  // ---- helpers -------------------------------------------------------------

  // epoch milliseconds, as the contract requires
  function now(e) {
    return Math.round(performance.timeOrigin + (e && e.timeStamp ? e.timeStamp : performance.now()));
  }

  // Passwords, emails and [data-sensitive] fields are never captured
  function isSensitive(target) {
    try {
      if (!target || !target.closest) return false;
      if (target.closest('[data-sensitive]')) return true;
      var t = (target.type || '').toLowerCase();
      return target.tagName === 'INPUT' && (t === 'password' || t === 'email');
    } catch (err) {
      return true; // when unsure, do not capture
    }
  }

  // Category only - the real character is never stored
  function keyCategory(key) {
    if (key === ' ') return 'space';
    if (key === 'Backspace') return 'backspace';
    if (key === 'Shift' || key === 'Control' || key === 'Alt' ||
        key === 'Meta' || key === 'CapsLock' || key === 'AltGraph') return 'modifier';
    if (typeof key === 'string' && key.length === 1 && /[a-zA-Z0-9]/.test(key)) return 'alnum';
    return 'other';
  }

  // Small stable hash (cyrb53) -> same browser gives the same fingerprint every time
  function hash53(str) {
    var h1 = 0xdeadbeef, h2 = 0x41c6ce57;
    for (var i = 0; i < str.length; i++) {
      var ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return 4294967296 * (2097151 & h2) + (h1 >>> 0);
  }

  // Device fingerprint, e.g. "fp_9a2c11ab" (contract 2.1: sent as a header, not in the body)
  function deviceFingerprint() {
    try {
      var parts = [
        navigator.userAgent, navigator.platform, navigator.language,
        navigator.hardwareConcurrency,
        screen.width + 'x' + screen.height + 'x' + screen.colorDepth,
        Intl.DateTimeFormat().resolvedOptions().timeZone
      ].join('|');
      var hex = hash53(parts).toString(16);
      while (hex.length < 8) hex = '0' + hex;
      return 'fp_' + hex.slice(0, 8);
    } catch (err) {
      return 'fp_unknown';
    }
  }

  // ---- the SDK -------------------------------------------------------------

  function DICD(opts) {
    if (!(this instanceof DICD)) return new DICD(opts);
    opts = opts || {};
    var base = (opts.apiBase === undefined || opts.apiBase === null) ? 'http://localhost:8000' : opts.apiBase;
    this.endpoint = base + '/api/v1/events';
    this.sessionId = opts.sessionId || null;
    this.batchSize = opts.batchSize || 20;
    this.flushMs = opts.flushMs || 2500;
    this.onDecision = typeof opts.onDecision === 'function' ? opts.onDecision : null;
    this.fingerprint = opts.deviceFingerprint || deviceFingerprint();

    this.buffer = [];
    this.clientSeq = 0;
    this.maxBuffer = 500;
    this.timer = null;
    this.running = false;
    this.lastScrollY = 0;
    this.handlers = [];
  }

  DICD.deviceFingerprint = deviceFingerprint;   // M1 can reuse it in /session/start

  DICD.prototype.start = function () {
    if (this.running) return;
    this.running = true;
    var self = this;
    this.lastScrollY = window.scrollY || 0;

    function on(target, type, fn) {
      var wrapped = function (e) { try { fn(e); } catch (err) { /* never break the page */ } };
      target.addEventListener(type, wrapped, true);
      self.handlers.push([target, type, wrapped]);
    }

    on(document, 'keydown', function (e) {
      if (isSensitive(e.target)) return;
      self.push({ type: 'key_down', t: now(e), key: keyCategory(e.key) });
    });
    on(document, 'keyup', function (e) {
      if (isSensitive(e.target)) return;
      self.push({ type: 'key_up', t: now(e), key: keyCategory(e.key) });
    });
    on(document, 'mousemove', function (e) {
      self.push({ type: 'mouse_move', t: now(e), x: e.clientX, y: e.clientY });
    });
    on(document, 'click', function (e) {
      self.push({ type: 'click', t: now(e), x: e.clientX, y: e.clientY, button: e.button });
    });
    on(document, 'scroll', function (e) {
      var y = window.scrollY || 0;
      var dy = y - self.lastScrollY;
      self.lastScrollY = y;
      if (dy !== 0) self.push({ type: 'scroll', t: now(e), scroll_dy: dy });
    });
    on(document, 'paste', function (e) {
      if (isSensitive(e.target)) return;
      self.push({ type: 'paste', t: now(e) });         // never read the pasted text
    });
    on(window, 'focus', function (e) { self.push({ type: 'focus', t: now(e) }); });
    on(window, 'blur', function (e) { self.push({ type: 'blur', t: now(e) }); });

    this.timer = setInterval(function () { self.flush(); }, this.flushMs);
  };

  DICD.prototype.stop = function () {
    if (!this.running) return;
    this.flush();                                       // send what is left
    this.running = false;
    clearInterval(this.timer);
    this.timer = null;
    this.handlers.forEach(function (h) { h[0].removeEventListener(h[1], h[2], true); });
    this.handlers = [];
  };

  DICD.prototype.push = function (ev) {
    if (this.buffer.length < this.maxBuffer) this.buffer.push(ev);
    if (this.buffer.length >= this.batchSize) this.flush();
  };

  DICD.prototype.flush = function () {
    if (!this.sessionId || this.buffer.length === 0) return;

    var batch = this.buffer;
    this.buffer = [];                    // a failed send simply skips this batch
    this.clientSeq += 1;
    var self = this;

    try {
      fetch(this.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-DICD-Device-FP': this.fingerprint          // contract 2.1
        },
        body: JSON.stringify({
          session_id: this.sessionId,
          client_seq: this.clientSeq,
          sent_at: Date.now(),
          events: batch
        }),
        keepalive: true
      }).then(function (res) {
        if (!res.ok) return null;                       // error reply: skip
        return res.json();
      }).then(function (decision) {
        if (decision && self.onDecision) {
          try { self.onDecision(decision); } catch (err) { /* host callback must not break us */ }
        }
      }).catch(function () { /* send failed: skip */ });
    } catch (err) { /* never crash the page */ }
  };

  window.DICD = DICD;
})();
