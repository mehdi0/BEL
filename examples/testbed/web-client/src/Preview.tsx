// V30 DOM code injection in the browser: eval of a value taken from the URL
export function Preview() {
  const formula = new URLSearchParams(window.location.search).get("f");
  const value = eval(formula ?? "0");
  return <div>{String(value)}</div>;
}
