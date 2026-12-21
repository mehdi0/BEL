// Browser code: a fetch here is NOT an SSRF and removeEventListener is NOT a deletion.
const API = "/api";

export async function getJson(url: string) {
  const r = await fetch(url);
  return r.json();
}

export async function loadProduct(id: string) {
  return getJson(`${API}/products/${id}`);
}

export function detach(el: HTMLElement, handler: () => void) {
  el.removeEventListener("scroll", handler);
}
