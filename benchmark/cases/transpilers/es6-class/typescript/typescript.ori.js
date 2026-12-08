class BaseGreeter {
  constructor(prefix) {
    this.prefix = prefix;
  }
}
class Greeter extends BaseGreeter {
  constructor(prefix, msg) {
    super(prefix);
    this.msg = msg;
  }
  hi() {
    return this.prefix + ":" + this.msg;
  }
}
console.log(new Greeter("ok", "hi").hi());
