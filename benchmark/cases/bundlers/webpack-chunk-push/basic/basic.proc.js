(self.webpackChunkApp = self.webpackChunkApp || []).push([[1], {
  10: (module, exports, __webpack_require__) => {
    const h = __webpack_require__(20);
    console.log(h.val);
  },
  20: (module, exports) => {
    exports.val = 7;
  }
}]);
