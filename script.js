(() => {
  "use strict";

  const HISTORY_KEY = "acshield-analysis-history";
  const REPORTS_KEY = "acshield-reports";
  const MAX_HISTORY = 5;

  const examples = {
    cargo: "PTT: Adres hatası nedeniyle kargonuz teslim edilemedi. Son 2 saat içinde bilgilerinizi güncelleyin: http://ptt-kargo-teslim.xyz",
    bank: "Ziraat: Hesabınız askıya alınacak! Burs onaylandı, hemen tıklayın ve IBAN bilgilerinizi doğrulayın: http://ziraat-burs.click",
    safe: "Merhaba, yarın saat 10.00'da görüşmek üzere. Toplantı notlarını e-posta ile gönderdim."
  };

  // Sık kötüye kullanılan üst düzey alan adları (TLD)
  const suspiciousExtensions = new Set([
    "xyz", "top", "click", "tk", "buzz", "icu", "online", "work", "country", "gq"
  ]);

  // Bilinen bağlantı kısaltma servisleri
  const shorteners = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "tiny.cc", "rb.gy"
  ]);

  // Sosyal mühendislik, aciliyet ve finansal baskı ifadeleri
  const urgencyTerms = [
    { pattern: /icra\s+takibi/i, finding: "“İcra takibi” ifadesiyle hukuki sonuç korkusu oluşturuluyor.", score: 22 },
    { pattern: /adres\s+hatas[ıi]/i, finding: "“Adres hatası” ifadesiyle kargo teslimatı bahanesi kullanılıyor.", score: 18 },
    { pattern: /hesab[ıi]n[ıi]z\s+ask[ıi]ya/i, finding: "Hesabın askıya alınacağı söylenerek hızlı hareket etmeniz isteniyor.", score: 22 },
    { pattern: /hemen\s+t[ıi]klay[ıi]n/i, finding: "“Hemen tıklayın” gibi aciliyet yaratan bir ifade kullanılıyor.", score: 14 },
    { pattern: /son\s+\d+\s+saat/i, finding: "Kısa bir süre sınırı belirtilerek baskı kuruluyor.", score: 15 },
    { pattern: /burs\s+onayland[ıi]/i, finding: "Beklenmedik burs vaadi kişisel veya finansal bilgi toplama amacı taşıyabilir.", score: 18 },
    { pattern: /\bkapora\b/i, finding: "Kapora istenmesi maddi kayıp riski oluşturabilir.", score: 20 },
    { pattern: /\bIBAN\b/i, finding: "IBAN talep ediliyor; finansal bilgilerinizi doğrulamadan paylaşmayın.", score: 16 },
    { pattern: /cezal[ıi]\s+i[sş]lem/i, finding: "“Cezalı işlem” ifadesiyle korku ve aciliyet oluşturuluyor.", score: 20 },
    { pattern: /ödül|ödeme\s+bekliyor|ücretsiz\s+hediye/i, finding: "Beklenmedik ödül veya ödeme vaadi şüpheli olabilir.", score: 12 }
  ];

  // Resmi kurum/banka/kargo adlarının taklit edilme kontrolü
  const impersonationChecks = [
    { name: "PTT", mention: /\bptt\b/i, domains: ["ptt.gov.tr"] },
    { name: "e-Devlet", mention: /e[\s-]?devlet|turkiye\.gov\.tr/i, domains: ["turkiye.gov.tr"] },
    { name: "Ziraat", mention: /\bziraat\b/i, domains: ["ziraatbank.com.tr"] },
    { name: "VakıfBank", mention: /vak[ıi]f\s*bank/i, domains: ["vakifbank.com.tr"] },
    { name: "HGS", mention: /\bhgs\b/i, domains: ["ptt.gov.tr", "kgm.gov.tr"] },
    { name: "KYK", mention: /\bkyk\b/i, domains: ["gsb.gov.tr", "turkiye.gov.tr"] },
    { name: "Yurtiçi Kargo", mention: /yurti[çc]i\s*kargo/i, domains: ["yurticikargo.com"] }
  ];

  const input = document.querySelector("#message-input");
  const charCount = document.querySelector("#char-count");
  const formMessage = document.querySelector("#form-message");
  const results = document.querySelector("#results");
  const resultTime = document.querySelector("#result-time");
  const riskCard = document.querySelector("#risk-card");
  const historyList = document.querySelector("#history-list");
  const emptyHistory = document.querySelector("#empty-history");
  let latestAnalysis = null;

  // Metin içindeki URL'leri ayıklar ve URL nesnesine dönüştürür
  function extractUrls(text) {
    // Önce http(s):// ile başlayan açık bağlantıları yakala
    const explicitMatches = text.match(/https?:\/\/[^\s<>"')\]}]+/gi) || [];
    // Ardından www. veya alan adı yapısındaki bağlantıları yakala
    const domainMatches = text.match(/(?<![a-z0-9-])(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+\b(?:\/[^\s<>"')\]}]*)?/gi) || [];

    const combined = [...explicitMatches, ...domainMatches];
    const normalized = [];

    for (const raw of combined) {
      const clean = raw.replace(/[),.!?;:'"\]}]+$/g, "");
      try {
        const candidate = /^https?:\/\//i.test(clean) ? clean : `https://${clean}`;
        const parsed = new URL(candidate);
        const parts = parsed.hostname.toLowerCase().split(".").filter(Boolean);
        // En az "alanadi.uzanti" yapısında ve uzantısı harflerden oluşan geçerli host kabul et
        if (parts.length >= 2 && /^[a-z]{2,}$/i.test(parts[parts.length - 1])) {
          normalized.push(parsed);
        }
      } catch {
        // Geçersiz URL kalıplarını atla
      }
    }

    return [...new Map(normalized.map((u) => [u.href, u])).values()];
  }

  function isDomainOrSubdomain(hostname, domain) {
    return hostname === domain || hostname.endsWith(`.${domain}`);
  }

  function analyzeMessage(text) {
    let score = 0;
    const findings = [];
    const addFinding = (message, points) => {
      findings.push(message);
      score += points;
    };
    const urls = extractUrls(text);

    if (urls.length === 0) {
      findings.push("Mesajda analiz edilebilecek bir bağlantı bulunamadı.");
    }

    for (const url of urls) {
      const host = url.hostname.toLowerCase();
      const extension = host.split(".").pop();
      if (suspiciousExtensions.has(extension)) {
        addFinding(`Bağlantı, sıkça kötüye kullanılabilen “.${extension}” uzantısını kullanıyor.`, 34);
      }
      if ([...shorteners].some((domain) => isDomainOrSubdomain(host, domain))) {
        addFinding("Kısaltılmış bağlantının gerçek hedefi gizli; tıklamadan önce hedef doğrulanamıyor.", 34);
      }
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || (host.startsWith("[") && host.endsWith("]"))) {
        addFinding("Bağlantı bir IP adresine yöneliyor; bu, sahte sitelerde görülebilen bir işarettir.", 34);
      }
      if (url.protocol === "http:") {
        addFinding("Bağlantı HTTPS yerine şifrelenmemiş HTTP kullanıyor.", 14);
      }
    }

    for (const check of impersonationChecks) {
      if (!check.mention.test(text)) continue;
      const hasOfficialDomain = urls.length > 0 && urls.every((url) =>
        check.domains.some((domain) => isDomainOrSubdomain(url.hostname.toLowerCase(), domain))
      );
      if (!hasOfficialDomain) {
        addFinding(`${check.name} adı geçiyor ancak bağlantı resmi alan adıyla eşleşmiyor (veya resmi bağlantı yok). Kurum taklidi olabilir.`, 36);
      }
    }

    for (const term of urgencyTerms) {
      if (term.pattern.test(text)) addFinding(term.finding, term.score);
    }

    if (findings.length === (urls.length === 0 ? 1 : 0)) {
      findings.push("Belirgin bir şüpheli bağlantı veya yaygın dolandırıcılık ifadesi tespit edilmedi. Yine de göndereni doğrulayın.");
    }

    score = Math.max(0, Math.min(100, score));
    return { score, findings, message: text, timestamp: new Date().toISOString() };
  }

  // 0-30: Güvenli | 31-65: Şüpheli | 66-100: Yüksek Risk
  function riskLevel(score) {
    if (score <= 30) return { className: "safe", label: "Güvenli", summary: "Belirgin bir risk işareti bulunmadı. Yine de dikkatli olun." };
    if (score <= 65) return { className: "suspicious", label: "Şüpheli", summary: "Bazı risk işaretleri bulundu. Bağlantıya tıklamadan önce doğrulayın." };
    return { className: "danger", label: "Yüksek Risk", summary: "Birden fazla önemli risk işareti bulundu. Bağlantıya tıklamayın ve bilgi paylaşmayın." };
  }

  function readStorage(key, fallback) {
    try {
      const value = JSON.parse(localStorage.getItem(key));
      return Array.isArray(value) ? value : fallback;
    } catch {
      return fallback;
    }
  }

  function saveHistory(analysis) {
    const history = readStorage(HISTORY_KEY, []);
    history.unshift({ message: analysis.message, score: analysis.score, timestamp: analysis.timestamp });
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, MAX_HISTORY)));
    } catch {
      formMessage.textContent = "Tarayıcı hafızasına erişilemedi; analiz sonucu yine de gösteriliyor.";
    }
    renderHistory();
  }

  function renderHistory() {
    const history = readStorage(HISTORY_KEY, []);
    historyList.replaceChildren();
    emptyHistory.hidden = history.length > 0;
    for (const item of history.slice(0, MAX_HISTORY)) {
      const level = riskLevel(Number(item.score) || 0);
      const row = document.createElement("li");
      row.className = "history-item";
      const text = document.createElement("span");
      text.className = "history-text";
      text.textContent = String(item.message || "").replace(/\s+/g, " ").slice(0, 140) || "Boş mesaj";
      text.title = text.textContent;
      const badge = document.createElement("span");
      badge.className = `history-score ${level.className}`;
      badge.textContent = `${Number(item.score) || 0}/100 · ${level.label}`;
      row.append(text, badge);
      historyList.append(row);
    }
  }

  function displayAnalysis(analysis) {
    const level = riskLevel(analysis.score);
    document.querySelector("#risk-score").textContent = String(analysis.score);
    document.querySelector("#risk-label").textContent = level.label;
    document.querySelector("#risk-summary").textContent = level.summary;
    const analyzedAt = new Date(analysis.timestamp);
    resultTime.dateTime = analysis.timestamp;
    resultTime.textContent = new Intl.DateTimeFormat("tr-TR", {
      dateStyle: "medium",
      timeStyle: "short"
    }).format(analyzedAt);
    riskCard.className = `risk-card ${level.className}`;
    const findingsList = document.querySelector("#findings-list");
    findingsList.replaceChildren();
    for (const finding of analysis.findings) {
      const item = document.createElement("li");
      item.textContent = finding;
      findingsList.append(item);
    }
    results.hidden = false;
    results.classList.remove("is-entering");
    void results.offsetWidth;
    results.classList.add("is-entering");
    document.querySelector("#report-message").textContent = "";
    document.querySelector("#report-button").disabled = false;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    results.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "nearest" });
  }

  input.addEventListener("input", () => {
    charCount.textContent = `${input.value.length.toLocaleString("tr-TR")} / 10.000`;
    formMessage.textContent = "";
  });

  document.querySelector("#analyze-button").addEventListener("click", () => {
    const message = input.value.trim();
    formMessage.textContent = "";
    if (!message) {
      formMessage.textContent = "Lütfen analiz etmek için bir SMS veya bağlantı girin.";
      input.focus();
      return;
    }
    latestAnalysis = analyzeMessage(message);
    displayAnalysis(latestAnalysis);
    saveHistory(latestAnalysis);
  });

  document.querySelector("#paste-button").addEventListener("click", async () => {
    formMessage.textContent = "";
    try {
      if (!navigator.clipboard?.readText) throw new Error("Clipboard API kullanılamıyor.");
      const text = await navigator.clipboard.readText();
      if (!text) {
        formMessage.textContent = "Panoda yapıştırılacak bir metin bulunamadı.";
        return;
      }
      input.value = text.slice(0, 10000);
      input.dispatchEvent(new Event("input"));
      input.focus();
    } catch {
      formMessage.textContent = "Panoya erişilemedi. Metni kopyalayıp kutuya elle yapıştırabilirsiniz.";
    }
  });

  document.querySelectorAll("[data-example]").forEach((button) => {
    button.addEventListener("click", () => {
      input.value = examples[button.dataset.example];
      input.dispatchEvent(new Event("input"));
      formMessage.textContent = "";
      input.focus();
    });
  });

  document.querySelector("#report-button").addEventListener("click", () => {
    if (!latestAnalysis) return;
    const reports = readStorage(REPORTS_KEY, []);
    reports.unshift({
      message: latestAnalysis.message,
      score: latestAnalysis.score,
      timestamp: new Date().toISOString()
    });
    try {
      localStorage.setItem(REPORTS_KEY, JSON.stringify(reports.slice(0, 50)));
      document.querySelector("#report-message").textContent = "Bildiriminiz bu tarayıcıya kaydedildi. Teşekkürler.";
      document.querySelector("#report-button").disabled = true;
    } catch {
      document.querySelector("#report-message").textContent = "Bildirim kaydedilemedi; tarayıcı hafızası kullanılamıyor.";
    }
  });

  document.querySelector("#clear-history-button").addEventListener("click", () => {
    try {
      localStorage.removeItem(HISTORY_KEY);
      renderHistory();
    } catch {
      emptyHistory.textContent = "Geçmiş temizlenemedi; tarayıcı hafızasına erişilemiyor.";
    }
  });

  renderHistory();
  input.dispatchEvent(new Event("input"));
})();
