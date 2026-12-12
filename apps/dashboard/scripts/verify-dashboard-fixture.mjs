import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const required = [
  "app/page.tsx",
  "app/api/dashboard/route.ts",
  "components/DashboardClient.tsx",
  "components/CausalGraph.tsx",
  "lib/data.ts",
  "lib/demo-data.ts",
  "lib/types.ts",
  "app/globals.css"
];
for (const file of required) {
  const full = path.join(root, file);
  if (!fs.existsSync(full)) throw new Error(`Missing dashboard file: ${file}`);
}
const demo = fs.readFileSync(path.join(root, "lib/demo-data.ts"), "utf8");
for (const token of ["Invoice 7281 Deleted", "0.899", "0.94", "0.28", "0.92", "ABB-005", "finance-service", "Accounting MCP"]) {
  if (!demo.includes(token)) throw new Error(`Demo fixture is missing expected token: ${token}`);
}
console.log("Dashboard fixture verification passed: 8/8 required incident signals found.");
