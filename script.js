const HISTORY_KEY = "acshield-analysis-history";
const REPORTS_KEY = "acshield-community-reports";
const MAX_HISTORY = 5;

const elements = {
  input: document.querySelector("#message-input"),
  charCount: document.querySelector("#char-count"),
  inputError: document.querySelector("#input-error"),
  pasteButton: document.querySelector("#paste-button"),
  analyzeButton: document.querySelector("#analyze-button"),
  actionStatus: document.querySelector("#action-status"),
  resultSection: document.querySelector("#result-section"),
  riskCard: document.querySelector("#risk-card"),
  riskScore: document.querySelector("#risk-score"),
  riskLabel: document.querySelector("#risk-label"),
  riskSummary: document.querySelector("#risk-summary"),
  findingsList: document.querySelector("#findings-list"),
  resultTime: document.querySelector("#result-time"),
  reportButton: document.querySelector("#report-button"),
  reportStatus: document.querySelector("#report-status"),
  historyList: document.querySelector("#history-list"),
  emptyHistory: document.querySelector("#empty-history"),
  clearHistoryButton: document.querySelector("#clear-history-button"),
  storageNotice: document.querySelector("#storage-notice"),
};

const examples = {
  cargo: "PTT: Kargonuz adres hatası nedeniyle bekletiliyor. Son 2 saat içinde cezalı işlem olmaması için hemen tıklayın: http://ptt-kargo-odeme.xyz",
  bank: "Ziraat Bankası: Hesabınız askıya alınacaktır. Burs onaylandı, aktarım için bilgilerinizi doğrulayın: https://ziraat-guvenli-dogrula.top",
  safe: "Merhaba, yarın saat 10.00'da görüşmek üzere. Toplantı notlarını kurumun bilinen uygulamasından paylaşacağım.",
};

// Türkçe karakterleri eşleştirmeyi kolaylaştırmak için sadeleştir.
const normalizeText = (value) =>
  value
    .toLocaleLowerCase("tr-TR")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/ı/g, "i");

const suspiciousExtensions = new Set([
  "xyz", "top", "click", "tk", "buzz", "icu", "online", "work", "zip", "country",
]);

const shortenerHosts = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "cutt.ly", "tiny.cc", "rb.gy", "shorturl.at", "rebrand.ly",
]);

const organizations = [
  { names: ["ptt"], domains: ["ptt.gov.tr", "pttavm.com"] },
  { names: ["e-devlet", "edevlet", "turkiye.gov.tr"], domains: ["turkiye.gov.tr", "e-devlet.gov.tr"] },
  { names: ["ziraat"], domains: ["ziraatbank.com.tr", "ziraat.com.tr"] },
  { names: ["vakifbank", "vakif bank"], domains: ["vakifbank.com.tr"] },
  { names: ["hgs"], domains: ["kgm.gov.tr", "ptt.gov.tr"] },
  { names: ["kyk"], domains: ["gsb.gov.tr", "kyk.gov.tr"] },
  { names: ["yurtici kargo", "yurtiçi kargo"], domains: ["yurticikargo.com"] },
];

const urgencyTerms = [
  "icra takibi",
  "adres hatasi",
  "hesabiniz askiya",
  "hemen tiklayin",
  "son 2 saat",
  "burs onaylandi",
  "kapora",
  "iban",
  "cezali islem",
  "son gun",
  "odemeniz bekliyor",
  "hesabinizi dogrulayin",
  "odul kazandiniz",
  "kargonuz bekletiliyor",
];

let latestAnalysis = null;
let history = [];
let storageAvailable = true;

const getRiskLevel = (score) => {
  if (score <= 30) return { key: "safe", label: "Düşük risk", summary: "Belirgin risk işareti bulunmadı; yine de göndereni doğrulamadan kişisel bilgi paylaşma." };
  if (score <= 65) return { key: "suspicious", label: "Şüpheli", summary: "Mesajda dikkat gerektiren işaretler var. Bağlantıyı açmadan önce kurumu resmi kanaldan doğrula." };
  return { key: "danger", label: "Yüksek risk", summary: "Birden fazla güçlü risk işareti bulundu. Bağlantıya tıklama ve bilgi paylaşma." };
};

const extractUrls = (text) => {
  // Mesajdaki URL biçimlerini bul; noktalama işaretlerini bağlantının dışında tut.
  const matches = text.match(/(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:\/[^\s<>"']*)?/gi) || [];
  return [...new Set(matches.map((candidate) =>
    candidate.replace(/[.,!?;:)\]}]+$/g, ""),
  ))];
};

const parseUrl = (value) => {
  try {
    return new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`);
  } catch {
    return null;
  }
};

const isHostOrSubdomain = (host, domain) =>
  host === domain || host.endsWith(`.${domain}`);

const isIpAddress = (host) =>
  /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) ||
  /^\[[\da-f:]+\]$/i.test(host);

const analyzeMessage = (message) => {
  const normalizedMessage = normalizeText(message);
  const urls = extractUrls(message);
  const parsedUrls = urls.map((value) => ({ value, parsed: parseUrl(value) }));
  const findings = [];
  let score = 0;

  const addFinding = (points, text) => {
    score += points;
    findings.push(text);
  };

  let riskyExtensionFound = false;
  let shortLinkFound = false;
  let ipLinkFound = false;
  let plainHttpFound = false;

  for (const { parsed } of parsedUrls) {
    if (!parsed) continue;
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const extension = host.split(".").pop();

    if (suspiciousExtensions.has(extension)) riskyExtensionFound = true;
    if ([...shortenerHosts].some((domain) => isHostOrSubdomain(host, domain))) shortLinkFound = true;
    if (isIpAddress(host)) ipLinkFound = true;
    if (parsed.protocol === "http:") plainHttpFound = true;
  }

  if (riskyExtensionFound) {
    addFinding(26, "Bağlantıda .xyz, .top veya .click gibi kötüye kullanımı sık görülen bir alan adı uzantısı var.");
  }
  if (shortLinkFound) {
    addFinding(20, "Kısaltılmış bağlantı hedefini gizliyor; açmadan önce gerçek adresini doğrulamak mümkün değil.");
  }
  if (ipLinkFound) {
    addFinding(32, "Bağlantı bir alan adı yerine doğrudan IP adresine gidiyor; bu, kimliği belirsiz sitelerde risk işaretidir.");
  }
  if (plainHttpFound) {
    addFinding(12, "Bağlantı HTTPS yerine şifrelenmemiş HTTP kullanıyor.");
  }

  // Kurum adını, aynı mesajdaki bağlantının beklenen resmi alan adıyla karşılaştır.
  for (const organization of organizations) {
    const mentioned = organization.names.some((name) =>
      normalizedMessage.includes(normalizeText(name)),
    );
    if (!mentioned) continue;

    const hasOfficialDomain = parsedUrls.some(({ parsed }) => {
      if (!parsed) return false;
      const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
      return organization.domains.some((domain) => isHostOrSubdomain(host, domain));
    });

    if (!hasOfficialDomain) {
      addFinding(
        66,
        `Mesajda ${organization.names[0]} adı geçiyor ancak beklenen resmi alan adına ait bir bağlantı doğrulanamadı.`,
      );
    }
  }

  const matchedTerms = urgencyTerms.filter((term) =>
    normalizedMessage.includes(normalizeText(term)),
  );
  if (matchedTerms.length > 0) {
    const shownTerms = matchedTerms.slice(0, 4).map((term) => `“${term}”`).join(", ");
    const extraCount = matchedTerms.length - Math.min(matchedTerms.length, 4);
    addFinding(
      Math.min(28, 12 + Math.max(0, matchedTerms.length - 1) * 4),
      `Aciliyet veya baskı oluşturan ifadeler bulundu: ${shownTerms}${extraCount > 0 ? ` ve ${extraCount} ifade daha` : ""}.`,
    );
  }

  if (findings.length === 0) {
    findings.push("Kontrol edilen metinde belirgin bir risk işareti bulunmadı.");
  }

  return {
    score: Math.min(100, score),
    findings,
    urls,
    level: getRiskLevel(Math.min(100, score)),
  };
};

const setActionStatus = (text) => {
  elements.actionStatus.textContent = text;
};

const showInputError = (text) => {
  elements.inputError.textContent = text;
  elements.input.setAttribute("aria-invalid", text ? "true" : "false");
};

const safeLoad = (key, fallback) => {
  try {
    const raw = localStorage.getItem(key);
    return raw === null ? fallback : JSON.parse(raw);
  } catch {
    storageAvailable = false;
    elements.storageNotice.textContent = "Tarayıcı hafızasına erişilemedi. Geçmiş ve bildirimler kaydedilemeyebilir.";
    return fallback;
  }
};

const saveToStorage = (key, value) => {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch {
    storageAvailable = false;
    elements.storageNotice.textContent = "Tarayıcı hafızasına yazılamadı. Depolama alanını veya tarayıcı izinlerini kontrol et.";
    return false;
  }
};

const formatDate = (timestamp) => {
  try {
    return new Intl.DateTimeFormat("tr-TR", {
      dateStyle: "short",
      timeStyle: "short",
    }).format(new Date(timestamp));
  } catch {
    return "Tarih bilgisi yok";
  }
};

const renderHistory = () => {
  elements.historyList.replaceChildren();
  elements.emptyHistory.hidden = history.length > 0;
  elements.clearHistoryButton.disabled = history.length === 0 || !storageAvailable;

  for (const item of history) {
    const row = document.createElement("li");
    row.className = "history-item";

    const message = document.createElement("span");
    message.className = "history-message";
    message.textContent = item.message;
    message.title = item.message;

    const score = document.createElement("span");
    score.className = "history-score";
    score.dataset.risk = item.level;
    score.textContent = `${item.score} / 100`;

    const date = document.createElement("time");
    date.className = "history-date";
    date.dateTime = item.timestamp;
    date.textContent = formatDate(item.timestamp);

    row.append(message, score, date);
    elements.historyList.append(row);
  }
};

const renderAnalysis = (analysis) => {
  const { score, findings, level, timestamp } = analysis;
  elements.riskCard.dataset.risk = level.key === "safe" ? "safe" : level.key;
  elements.riskScore.textContent = String(score);
  elements.riskLabel.textContent = level.label;
  elements.riskSummary.textContent = level.summary;
  elements.resultTime.textContent = formatDate(timestamp);
  elements.findingsList.replaceChildren();

  for (const finding of findings) {
    const item = document.createElement("li");
    item.textContent = finding;
    elements.findingsList.append(item);
  }

  elements.resultSection.hidden = false;
  elements.reportButton.disabled = false;
  elements.reportButton.textContent = "Dolandırıcılık Olarak Bildir";
  elements.reportStatus.textContent = "";
};

const updateHistory = (analysis) => {
  history = [
    {
      message: analysis.message.slice(0, 280),
      score: analysis.score,
      level: analysis.level.key,
      timestamp: analysis.timestamp,
    },
    ...history.filter((item) => item.timestamp !== analysis.timestamp),
  ].slice(0, MAX_HISTORY);

  if (storageAvailable) saveToStorage(HISTORY_KEY, history);
  renderHistory();
};

const runAnalysis = () => {
  const message = elements.input.value.trim();
  setActionStatus("");
  showInputError("");

  if (!message) {
    showInputError("Analiz etmek için bir SMS veya bağlantı ekle.");
    elements.input.focus();
    return;
  }

  const result = analyzeMessage(message);
  const analysis = {
    ...result,
    message,
    timestamp: new Date().toISOString(),
  };
  latestAnalysis = analysis;
  renderAnalysis(analysis);
  updateHistory(analysis);
  elements.resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
};

elements.input.addEventListener("input", () => {
  elements.charCount.textContent = `${elements.input.value.length.toLocaleString("tr-TR")} / 10.000`;
  showInputError("");
  latestAnalysis = null;
  elements.resultSection.hidden = true;
});

elements.pasteButton.addEventListener("click", async () => {
  setActionStatus("");
  showInputError("");

  if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
    setActionStatus("Panoya erişilemiyor. Metni kopyalayıp kutuya dokunarak yapıştır.");
    return;
  }

  try {
    const clipboardText = await navigator.clipboard.readText();
    if (!clipboardText) {
      setActionStatus("Panoda yapıştırılacak metin yok.");
      return;
    }
    elements.input.value = clipboardText.slice(0, 10000);
    elements.input.dispatchEvent(new Event("input"));
    elements.input.focus();
    setActionStatus("Metin panodan eklendi.");
  } catch {
    setActionStatus("Panoya erişim izni verilmedi. Metni kutuya dokunarak kendin yapıştırabilirsin.");
  }
});

elements.analyzeButton.addEventListener("click", runAnalysis);
elements.input.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") runAnalysis();
});

document.querySelectorAll("[data-example]").forEach((button) => {
  button.addEventListener("click", () => {
    elements.input.value = examples[button.dataset.example];
    elements.input.dispatchEvent(new Event("input"));
    elements.input.focus();
    setActionStatus("");
    showInputError("");
  });
});

elements.reportButton.addEventListener("click", () => {
  if (!latestAnalysis) return;
  if (!storageAvailable) {
    elements.reportStatus.textContent = "Bildirim kaydedilemedi; tarayıcı hafızasına erişilemiyor.";
    return;
  }

  const reports = safeLoad(REPORTS_KEY, []);
  if (!Array.isArray(reports)) {
    elements.reportStatus.textContent = "Bildirim kaydedilemedi: kayıt biçimi okunamadı.";
    return;
  }

  const report = {
    message: latestAnalysis.message.slice(0, 1000),
    score: latestAnalysis.score,
    timestamp: new Date().toISOString(),
  };

  if (!saveToStorage(REPORTS_KEY, [...reports, report].slice(-50))) {
    elements.reportStatus.textContent = "Bildirim tarayıcı hafızasına kaydedilemedi.";
    return;
  }

  elements.reportButton.disabled = true;
  elements.reportButton.textContent = "Bildirimin kaydedildi";
  elements.reportStatus.textContent = "Teşekkürler. Bildirim yalnızca bu tarayıcıda saklandı; merkezi bir ekibe gönderilmedi.";
});

elements.clearHistoryButton.addEventListener("click", () => {
  if (!storageAvailable) {
    elements.storageNotice.textContent = "Geçmiş temizlenemedi; tarayıcı hafızasına erişilemiyor.";
    return;
  }

  try {
    localStorage.removeItem(HISTORY_KEY);
    history = [];
    renderHistory();
    elements.storageNotice.textContent = "";
  } catch {
    elements.storageNotice.textContent = "Geçmiş temizlenemedi. Tarayıcı hafıza erişimini kontrol et.";
  }
});

history = safeLoad(HISTORY_KEY, []);
if (!Array.isArray(history)) {
  history = [];
  elements.storageNotice.textContent = "Kayıtlı analiz geçmişi okunamadı; yeni analizler bu tarayıcıda saklanabilir.";
}
renderHistory();
