class Animal extends Base {
  constructor(name) {
    super(name);
    this.name = name;
  }
  speak() {
    return this.name;
  }
  static kind() {
    return "animal";
  }
}
