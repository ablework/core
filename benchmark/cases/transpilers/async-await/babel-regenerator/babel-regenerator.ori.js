const load = async function(id) {
  const res = await api.get(id);
  return res;
};
console.log(load(1));
