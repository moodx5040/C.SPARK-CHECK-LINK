(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const form = $("#scan-form"), input = $("#url-input"), results = $("#results");
  const knownTrackers = [
    "iplogger.com","iplogger.org","2no.co","yip.su","grabify.link",
    "grabify.icu","blasze.com","ps3cfw.com","whatstheirip.com","ip-tracker.org"
  ];
  const shorteners = ["bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","rebrand.ly","shorturl.at","tiny.cc","lnkd.in"];
  const suspiciousWords = ["login","verify","verification","secure","account","update","password","wallet","banking","signin","confirm","ربح","تأكيد","تحقق","تسجيل","دخول","حساب","كلمة-المرور"];
  const redirectParams = ["url","redirect","redirect_url","next","return","returnto","continue","target","dest","destination","out","link"];
  let lastReport = "";

  function addFinding(list, level, title, detail, points) {
    list.push({level,title,detail,points});
  }
  function normalize(raw) {
    let value = raw.trim();
    if (!value) throw new Error("أدخل رابطاً أولاً.");
    if (/[\u0000-\u001f\s]/.test(value)) throw new Error("الرابط يحتوي على مسافات أو محارف غير صالحة. تأكد من نسخه بشكل صحيح.");
    if (!/^[a-zA-Z][a-zA-Z\d+.-]*:/.test(value)) value = "https://" + value;
    let url;
    try { url = new URL(value); } catch { throw new Error("تعذّر فهم الرابط. تأكد من كتابته بصيغة صحيحة."); }
    if (!["http:","https:"].includes(url.protocol)) throw new Error("هذا النوع من الروابط غير مدعوم. استخدم رابط HTTP أو HTTPS.");
    if (!url.hostname || !url.hostname.includes(".")) throw new Error("اسم النطاق غير مكتمل.");
    return url;
  }
  function isIp(host) {
    return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[[0-9a-f:]+\]$/i.test(host);
  }
  function matchesDomain(host, list) {
    return list.some(d => host === d || host.endsWith("." + d));
  }
  function analyze(raw) {
    const url = normalize(raw), host = url.hostname.toLowerCase().replace(/\.$/,"");
    const findings = []; let score = 0;
    const add = (level,title,detail,points) => { addFinding(findings,level,title,detail,points); score += points; };
    if (matchesDomain(host, knownTrackers)) add("bad","نطاق تتبّع معروف","يطابق النطاق قائمة محلية مدمجة لخدمات تُستخدم في إنشاء روابط تتبّع أو جمع معلومات اتصال.",85);
    if (matchesDomain(host, shorteners)) add("warn","رابط مختصر","الوجهة النهائية مخفية خلف خدمة اختصار. لا يمكن التحقق من التحويل دون خدمة فحص خارجية.",22);
    if (url.protocol === "http:") add("warn","اتصال غير مشفّر","الرابط يستخدم HTTP بدلاً من HTTPS؛ البيانات المتبادلة قد لا تكون محمية أثناء النقل.",12);
    if (isIp(host)) add("warn","استخدام عنوان IP مباشر","الرابط يتجه إلى عنوان رقمي بدلاً من اسم نطاق اعتيادي.",18);
    if (url.username || url.password) add("bad","بيانات اعتماد داخل الرابط","يحتوي الرابط على اسم مستخدم أو كلمة مرور قبل اسم النطاق، وهي حيلة قد تُستخدم لإخفاء الوجهة.",35);
    if (host.split(".").length >= 5) add("warn","نطاقات فرعية كثيرة","عدد مستويات النطاق مرتفع وقد يجعل قراءة النطاق الحقيقي أكثر صعوبة.",12);
    if (host.startsWith("xn--") || host.split(".").some(x => x.startsWith("xn--"))) add("warn","أحرف نطاق دولية (Punycode)","قد تُستخدم الأحرف المشابهة بصرياً لانتحال اسم نطاق معروف. تحقق من اسم النطاق الأصلي.",18);
    if (raw.length > 180) add("warn","رابط طويل بشكل ملحوظ","الروابط الطويلة قد تخفي معاملات أو وجهات تحويل إضافية.",8);
    if (url.port && !["80","443"].includes(url.port)) add("warn","منفذ غير شائع","الرابط يستخدم منفذاً غير افتراضي لمواقع الويب.",10);
    const decoded = (() => { try { return decodeURIComponent(url.href).toLowerCase(); } catch { return url.href.toLowerCase(); } })();
    const wordHits = suspiciousWords.filter(w => decoded.includes(w));
    if (wordHits.length >= 2) add("warn","كلمات مرتبطة بالحسابات والتحقق","ظهرت عدة كلمات قد ترتبط بتسجيل الدخول أو التحقق. وجودها وحده لا يثبت التصيّد.",Math.min(16,wordHits.length*5));
    const params = [...url.searchParams.keys()].map(x=>x.toLowerCase());
    if (params.some(p => redirectParams.includes(p))) add("warn","معامل إعادة توجيه","يحتوي الرابط على معامل قد يحدد وجهة أخرى بعد فتحه. لا يمكن التحقق من الوجهة النهائية هنا.",15);
    if (/\.(?:exe|apk|bat|cmd|scr|msi|dmg|iso)(?:$|[?#])/i.test(url.pathname)) add("bad","رابط تنزيل ملف تنفيذي","امتداد المسار يشير إلى ملف قد ينفّذ أو يثبت برامج على الجهاز. لا تفتحه إن لم تكن تثق بالمصدر.",28);
    if (url.hostname.length > 45) add("warn","اسم نطاق طويل","اسم النطاق أطول من المعتاد وقد يصعب تمييزه بصرياً.",8);
    if (!findings.length) addFinding(findings,"good","لم تظهر مؤشرات ضمن القواعد المحلية","لم تتطابق بنية الرابط مع مؤشرات الكشف المدمجة. هذه ليست شهادة أمان.",0);
    score = Math.min(100, score);
    const critical = findings.some(f=>f.level==="bad");
    const label = critical || score>=60 ? "مخاطر مرتفعة" : score>=25 ? "مخاطر متوسطة" : "غير متحقق";
    return {url,host,score,label,findings,critical};
  }
  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  function render(report) {
    const {url,host,score,label,findings,critical} = report;
    results.hidden = false;
    $("#score").textContent = score;
    $("#risk-label").textContent = label;
    $("#risk-label").style.color = critical || score>=60 ? "var(--red)" : score>=25 ? "var(--amber)" : "var(--cyan)";
    $("#gauge").style.background = `conic-gradient(${critical || score>=60 ? "var(--red)" : score>=25 ? "var(--amber)" : "var(--cyan)"} ${score*3.6}deg,#26384e ${score*3.6}deg)`;
    $("#verdict").textContent = critical || score>=60 ? "توقّف — لا تفتح الرابط" : score>=25 ? "تعامل معه بحذر" : "لم تظهر مؤشرات واضحة";
    $("#summary").textContent = critical ? "تم العثور على مؤشر قوي يستدعي تجنّب الرابط." : score>=25 ? "تم العثور على إشارات تستحق التحقق قبل فتح الرابط." : "لم تكشف القواعد المحلية مؤشرات واضحة، لكن حالة الرابط لا تزال غير متحققة.";
    $("#confidence").textContent = "تحليل نصّي محلي — ليس فحص سمعة مباشر";
    const details = [
      ["اسم النطاق",host],["البروتوكول",url.protocol.replace(":","").toUpperCase()],
      ["طول الرابط",url.href.length+" حرف"],["النطاقات الفرعية",Math.max(0,host.split(".").length-2)],
      ["المنفذ",url.port || "افتراضي"],["معاملات URL",url.searchParams.size]
    ];
    $("#url-details").innerHTML = details.map(([k,v])=>`<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join("");
    $("#findings").innerHTML = findings.map(f=>`<div class="finding ${f.level}"><span class="finding-mark">${f.level==="bad"?"!":f.level==="warn"?"△":"✓"}</span><div><b>${escapeHtml(f.title)}</b><p>${escapeHtml(f.detail)}</p></div></div>`).join("");
    $("#advice").textContent = critical ? "لا تفتح الرابط ولا تشارك بياناتك معه. إذا وصلك من شخص تعرفه، تحقق منه عبر وسيلة تواصل مستقلة." : score>=25 ? "لا تفتح الرابط مباشرة. اسأل المرسل عن الغرض منه وتحقق من النطاق والوجهة عبر مصدر موثوق." : "لا تعتبر النتيجة إثباتاً للأمان. تجنب إدخال كلمات المرور أو البيانات الشخصية إذا لم تكن متأكداً من الجهة.";
    lastReport = `C.SPARK CHECK LINK\nالرابط: ${url.href}\nالنطاق: ${host}\nمؤشر المخاطر: ${score}/100\nالتصنيف: ${label}\n\n` + findings.map(f=>`- ${f.title}: ${f.detail}`).join("\n") + "\n\nتنبيه: فحص محلي ساكن، لا يثبت أمان الرابط ولا يفحص التحويلات أو محتوى الموقع.";
    results.scrollIntoView({behavior:"smooth",block:"start"});
  }
  form.addEventListener("submit", e => {
    e.preventDefault();
    try {
      $("#scan-btn").disabled = true;
      const report = analyze(input.value);
      render(report);
    } catch(err) {
      alert(err.message || "حدث خطأ أثناء تحليل الرابط.");
    } finally { $("#scan-btn").disabled = false; }
  });
  $("#clear-btn").addEventListener("click",()=>{input.value="";input.focus();});
  $("#reset-btn").addEventListener("click",()=>{input.value="";results.hidden=true;input.focus();window.scrollTo({top:0,behavior:"smooth"});});
  $("#copy-report").addEventListener("click",async()=>{
    if(!lastReport)return;
    try { await navigator.clipboard.writeText(lastReport); $("#copy-report").textContent="تم نسخ التقرير ✓"; }
    catch { alert("تعذّر النسخ تلقائياً. يمكنك تحديد التقرير من الصفحة."); }
  });
  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    window.addEventListener("load",()=>navigator.serviceWorker.register("./sw.js").catch(()=>{}));
  }
})();