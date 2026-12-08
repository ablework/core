const secret = new Proxy({ greet: "SGVsbG8=", world: "V29ybGQ=" }, {
  get(t, k) {
    return atob(t[k]);
  }
});
console.log(secret.greet + " " + secret["world"]);
