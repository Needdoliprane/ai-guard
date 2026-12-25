import { test } from "node:test";
import assert from "node:assert/strict";
import { shallowView, textOf } from "./r2-view-harness.mjs";

function expected(part,total,locale) {
  const scale = 1000n * BigInt(part), count = BigInt(total);
  const dec = locale === "fr" ? "," : ".";
  if (part > 0 && scale < count) return "< 0" + dec + "1%";
  if (part < total && scale > 999n*count) return "> 99" + dec + "9%";
  const tenths = scale/count + (scale%count*2n >= count ? 1n : 0n);
  return String(tenths/10n) + (tenths%10n ? dec + String(tenths%10n) : "") + "%";
}

for (const locale of ["fr","en"]) {
  test("decimal ties have the same nearest tenth in the pie and hover, " + locale, () => {
    const wrong = [];
    for (const [part,total] of [[23,80],[41,80],[51,80],[29,400],[28,400],[30,400],
        [0,400],[400,400],[1,1000],[999,1000],[1,4096],[4095,4096]]) {
      const ui = shallowView("components/charts/VerdictDistributionChart", "VerdictDistributionChart",
        { data:{ allow:part, deny:total-part, requireApproval:0 } }, locale);
      try {
        const nodes = ui.render();
        const hover = nodes.find(n=>n.tag==="Tooltip").content;
        for (const [key,n] of [["allow",part],["deny",total-part]]) {
          const label = textOf(nodes.find(x=>x.tag==="li" && x.key===key).children);
          const tip = n ? textOf(hover({active:true,payload:[{name:"sample",value:n}]})) : "";
          const target = expected(n,total,locale);
          if (!label.endsWith(target) || (n && !tip.includes("("+target+")"))) {
            wrong.push({n,total,target,label,tip});
          }
        }
      } finally { ui.close(); }
    }
    assert.deepEqual(wrong, [], "round once at the tenth of a percent");
  });
}
