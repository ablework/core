import _api from "./api";
export var loadProfile = async function(id) {
  return _api.fetchUser(id);
};
