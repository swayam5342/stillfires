// The rule's real test, "ends with \mshta.exe, ignoring case", decides whether the call gets through.
const path = "C:\\Windows\\System32\\mshta.exe";
const logs = {
  none: ["Image", path],
  name: ["Image", "mshta.exe"],
  field: ["process.executable", path],
  lower: ["Image", path.toLowerCase()],
};
const scene = document.getElementById("scene");
const form = document.getElementById("try");
const outcome = document.getElementById("outcome");
const call = document.getElementById("call");
const wire = document.getElementById("wire");
let run = 0; // a newer click cancels an older call

const look = () => {
  const pick = form.elements.change.value;
  const [field, value] = logs[pick];
  return { pick, field, value, fires: field === "Image" && value.toLowerCase().endsWith("\\mshta.exe") };
};
const reset = () => {
  run++;
  scene.classList.remove("lit", "calling", "heard");
  scene.classList.toggle("down", !look().fires);
  outcome.textContent = "Light it and see if anyone at the station picks up.";
};
const finish = ({ pick, field, value, fires }) => {
  scene.classList.remove("calling");
  scene.classList.toggle("heard", fires);
  outcome.textContent =
    pick === "field" ? `Nobody heard. The rule reads Image, and that now arrives as ${field}.`
    : !fires ? `Nobody heard. The rule wants \\mshta.exe at the end, and the log just says ${value}.`
    : pick === "lower" ? "They picked up. Sigma ignores upper and lower case, so this change did no harm."
    : `They picked up. ${value} ends in \\mshta.exe, so the rule fired.`;
};
form.addEventListener("change", reset);
form.addEventListener("submit", (e) => {
  e.preventDefault();
  reset();
  const mine = run, now = look();
  scene.classList.add("lit");
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return finish(now);
  outcome.textContent = "The lookout is calling it in…";
  scene.classList.add("calling");
  const end = wire.getTotalLength() * (now.fires ? 1 : 0.42), start = performance.now();
  const step = (t) => {
    if (mine !== run) return;
    const k = Math.min(1, Math.max(0, (t - start) / (now.fires ? 1500 : 800)));
    const p = wire.getPointAtLength(end * k);
    call.setAttribute("cx", p.x);
    call.setAttribute("cy", p.y);
    k < 1 ? requestAnimationFrame(step) : finish(now);
  };
  requestAnimationFrame(step);
});
reset();
