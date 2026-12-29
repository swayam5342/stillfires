// Runs the rule's real test (ends with, ignoring case) on the changed event.
const path = "C:\\Windows\\System32\\mshta.exe";
const changes = {
  none: ["Image", path],
  name: ["Image", "mshta.exe"],
  slash: ["Image", path.replaceAll("\\", "/")],
  field: ["process.executable", path],
  lower: ["Image", path.toLowerCase()],
};
const tester = document.querySelector(".tester");
const show = () => {
  const pick = tester.querySelector("input:checked").value;
  const [field, value] = changes[pick];
  const fires = field === "Image" && value.toLowerCase().endsWith("\\mshta.exe");
  document.getElementById("event").textContent = `${field}: ${value}`;
  document.getElementById("why").textContent =
    field !== "Image" ? "There is no Image field to look at any more."
    : !fires ? "The value no longer ends in \\mshta.exe."
    : pick === "lower" ? "Sigma ignores letter case, so this change is harmless."
    : "The value ends in \\mshta.exe.";
  document.getElementById("verdict").textContent = fires ? "The rule fires" : "Silent. It can’t fire";
  tester.querySelector(".result").classList.toggle("fires", fires);
};
tester.addEventListener("change", show);
show();
