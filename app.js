const $ = (id) => document.getElementById(id);
let reportData = null;
const ipv4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

function setText(id, value) { $(id).textContent = value || "Not available"; }
function source(label) { const e = document.createElement("span"); e.textContent = label; $("sources").append(e); }
function registryFor(country) { const c = (country || "").toUpperCase(); if (["US","CA","PR"].includes(c)) return "ARIN (inferred)"; if (["IN","JP","AU","SG","CN","KR","ID","TH","MY","NZ"].includes(c)) return "APNIC (inferred)"; if (["GB","DE","FR","NL","IT","ES","SE","CH","PL","RU"].includes(c)) return "RIPE NCC (inferred)"; return "RIR not confirmed"; }
function riskFrom(vt) { const bad = (vt?.malicious || 0) + (vt?.suspicious || 0); if (!vt?.configured) return { level:"neutral", text:"No reputation data", summary:"Routing and ownership records were resolved successfully. Add a VirusTotal API key in Vercel to include public abuse-history signals in future reports." }; if (bad >= 5) return { level:"high", text:"Elevated signal", summary:`Public reputation sources flag ${bad} adverse detection(s). This is a context signal, not proof of malicious activity; verify against organization scope and incident evidence.` }; if (bad) return { level:"medium", text:"Review recommended", summary:`Public reputation sources show ${bad} adverse detection signal(s). Review the indicator in its operating context before making a security decision.` }; return { level:"low", text:"Low public signal", summary:"No adverse public detection signals were returned by the reputation source at the time of lookup. This does not guarantee that the address is safe." }; }
async function lookup(ip) {
  $("formError").textContent = ""; $("report").classList.add("hidden"); $("loading").classList.remove("hidden"); $("scanButton").disabled = true;
  let n = 1; const ticker = setInterval(()=> { n = n % 4 + 1; $("stage").textContent = `0${n}`; }, 500);
  try {
    const [geoRes, bgpRes, vtRes] = await Promise.allSettled([
      fetch(`https://ipwho.is/${encodeURIComponent(ip)}`).then(r=>r.json()),
      fetch(`https://api.bgpview.io/ip/${encodeURIComponent(ip)}`).then(r=>r.json()),
      fetch(`/api/reputation?ip=${encodeURIComponent(ip)}`).then(r=>r.json())
    ]);
    const geo = geoRes.status === "fulfilled" && geoRes.value.success !== false ? geoRes.value : {};
    const bgp = bgpRes.status === "fulfilled" && bgpRes.value.data ? bgpRes.value.data : {};
    const vt = vtRes.status === "fulfilled" ? vtRes.value : { configured:false };
    const asnObj = bgp.prefixes?.[0]?.asn || bgp.asn || {};
    const asn = asnObj.asn || geo.connection?.asn || "Not resolved";
    const prefixes = (bgp.prefixes || []).map(p => p.prefix).filter(Boolean);
    const org = asnObj.name || geo.connection?.org || geo.connection?.isp || "Not published";
    const risk = riskFrom(vt);
    reportData = { ip, generatedAt:new Date().toISOString(), asn, organization:org, country:geo.country || null, countryCode:geo.country_code || null, city:geo.city || null, registry:registryFor(geo.country_code), isp:geo.connection?.isp || org, networkOwner:geo.connection?.org || org, prefixes, peering:asnObj.description ? `ASN description: ${asnObj.description}` : "Public peering data unavailable", abuseContact:"Not published by the passive data source", reputation:vt, risk:{level:risk.text, summary:risk.summary}, provenance:["ipwho.is - IP geolocation and ISP metadata", "BGPView - public BGP ASN and prefix records", ...(vt.configured ? ["VirusTotal - public IP reputation signal"] : [])] };
    render(reportData, risk); 
  } catch (error) { $("formError").textContent = "The public intelligence sources could not be reached. Please try again."; }
  finally { clearInterval(ticker); $("loading").classList.add("hidden"); $("scanButton").disabled = false; }
}
function render(d, r) {
  setText("reportIp", d.ip); setText("reportTime", `Generated ${new Date(d.generatedAt).toLocaleString()}`); setText("asn", d.asn); setText("country", d.countryCode || d.country); setText("prefix", d.prefixes[0] || "Not published"); setText("risk", r.text);
  setText("org", d.organization); setText("registry", d.registry); setText("owner", d.networkOwner); setText("location", [d.city,d.country].filter(Boolean).join(", ")); setText("isp", d.isp); setText("abuse", d.abuseContact); setText("peering", d.peering);
  $("prefixList").replaceChildren(); (d.prefixes.slice(0,12).length ? d.prefixes.slice(0,12) : ["No prefix records returned"]).forEach(p=>{const e=document.createElement("span");e.textContent=p;$("prefixList").append(e)});
  const b=$("riskBadge"); b.className=`risk-badge ${r.level}`; b.textContent=r.text; $("summary").textContent=r.summary;
  $("vtNote").textContent=d.reputation.configured ? `VirusTotal: ${d.reputation.malicious||0} malicious, ${d.reputation.suspicious||0} suspicious detections.` : "Optional VirusTotal enrichment is not configured.";
  $("sources").replaceChildren(); d.provenance.forEach(source); $("report").classList.remove("hidden"); $("report").scrollIntoView({behavior:"smooth",block:"start"});
}
$("lookupForm").addEventListener("submit", e=>{e.preventDefault();const ip=$("ipInput").value.trim();if(!ipv4.test(ip)){$("formError").textContent="Enter a valid public IPv4 address, for example 8.8.8.8.";return}lookup(ip)});
document.querySelectorAll("[data-ip]").forEach(b=>b.addEventListener("click",()=>{$("ipInput").value=b.dataset.ip;lookup(b.dataset.ip)}));
$("jsonBtn").addEventListener("click",()=>{if(!reportData)return;const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(reportData,null,2)],{type:"application/json"}));a.download=`anisas-asn-${reportData.ip}.json`;a.click();URL.revokeObjectURL(a.href)});
$("pdfBtn").addEventListener("click",()=>{if(!reportData)return;const {jsPDF}=window.jspdf;const doc=new jsPDF();const d=reportData;doc.setFillColor(7,18,27);doc.rect(0,0,210,297,"F");doc.setTextColor(185,244,74);doc.setFontSize(10);doc.text("ANISAS / MODULE 01",16,18);doc.setTextColor(233,243,242);doc.setFontSize(25);doc.text("ASN & ISP Intelligence Report",16,34);doc.setFontSize(11);doc.setTextColor(145,168,171);doc.text(`Target IP: ${d.ip}`,16,43);doc.text(`Generated: ${new Date(d.generatedAt).toLocaleString()}`,16,50);let y=67;const rows=[["ASN",d.asn],["Organization",d.organization],["Country",d.country||"Not available"],["Registry",d.registry],["ISP",d.isp],["Network owner",d.networkOwner],["Prefixes",d.prefixes.join(", ")||"Not available"],["Risk synopsis",d.risk.summary]];rows.forEach(([k,v])=>{doc.setTextColor(185,244,74);doc.setFontSize(9);doc.text(k.toUpperCase(),16,y);doc.setTextColor(233,243,242);doc.setFontSize(10);const lines=doc.splitTextToSize(String(v),158);doc.text(lines,48,y);y+=Math.max(12,lines.length*6+5);if(y>270){doc.addPage();doc.setFillColor(7,18,27);doc.rect(0,0,210,297,"F");y=22}});doc.setTextColor(145,168,171);doc.setFontSize(8);doc.text("Data provenance: " + d.provenance.join(" | "),16,y+12,{maxWidth:178});doc.save(`anisas-asn-${d.ip}.pdf`)});
