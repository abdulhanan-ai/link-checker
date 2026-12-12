'use strict';

/* Link Checker — pure client-side URL structure analysis.
   The suspicious link is never opened or fetched. */

var BRANDS = [
  { name: 'JazzCash', keys: ['jazzcash'], domains: ['jazzcash.com.pk'] },
  { name: 'Easypaisa', keys: ['easypaisa'], domains: ['easypaisa.com.pk'] },
  { name: 'Meezan Bank', keys: ['meezanbank', 'meezan'], domains: ['meezanbank.com'] },
  { name: 'HBL', keys: ['hbl'], domains: ['hbl.com'] },
  { name: 'UBL', keys: ['ubl'], domains: ['ubldigital.com', 'ubl.com.pk'] },
  { name: 'MCB', keys: ['mcb'], domains: ['mcb.com.pk'] },
  { name: 'Allied Bank', keys: ['alliedbank', 'abl'], domains: ['abl.com'] },
  { name: 'Bank Alfalah', keys: ['bankalfalah', 'alfalah'], domains: ['bankalfalah.com'] },
  { name: 'Daraz', keys: ['daraz'], domains: ['daraz.pk'] },
  { name: 'FBR', keys: ['fbr'], domains: ['fbr.gov.pk'] },
  { name: 'NADRA', keys: ['nadra'], domains: ['nadra.gov.pk'] },
  { name: 'BISP / Ehsaas', keys: ['bisp', 'ehsaas'], domains: ['bisp.gov.pk', 'pass.gov.pk'] },
  { name: 'PTCL', keys: ['ptcl'], domains: ['ptcl.com.pk'] },
  { name: 'Jazz', keys: ['jazz'], domains: ['jazz.com.pk'] },
  { name: 'Telenor', keys: ['telenor'], domains: ['telenor.com.pk'] },
  { name: 'Zong', keys: ['zong'], domains: ['zong.com.pk'] },
  { name: 'Ufone', keys: ['ufone'], domains: ['ufone.com'] },
  { name: 'State Bank of Pakistan', keys: ['sbp', 'statebank'], domains: ['sbp.org.pk'] },
  { name: 'Pakistan Post', keys: ['pakistanpost', 'pakpost'], domains: ['pakpost.gov.pk'] },
  { name: 'TCS', keys: ['tcs'], domains: ['tcs.com.pk'] },
  { name: 'Leopards Courier', keys: ['leopardscourier', 'leopards'], domains: ['leopardscourier.com'] }
];

var SHORTENERS = ['bit.ly','tinyurl.com','t.co','rb.gy','cutt.ly','shorturl.at','is.gd','v.gd','rebrandly.com','ow.ly','buff.ly','s.id','short.io','tiny.cc'];
var SUSPICIOUS_TLDS = ['xyz','top','click','online','site','live','buzz','icu','monster','quest','cfd','sbs','rest','gq','tk','ml','ga','cf','work','support','zip','mov'];
var FREE_HOSTS = ['blogspot.com','wordpress.com','weebly.com','wixsite.com','github.io','netlify.app','vercel.app','firebaseapp.com','web.app','pages.dev','glitch.me','repl.co'];
var LURE_WORDS = [
  'free','prize','winner','inaam','inam','verify','verification','otp','pin','urgent','claim','bonus','gift','lottery','account blocked','account-blocked','blocked','suspended','login','password','reward','cashback','offer','jeet','jeeta','mubarak','payment pending','parcel','customs','refund'
];
var DOWNLOAD_EXTS = ['apk','exe','scr','bat','cmd','msi','dmg','jar','zip','rar','7z'];

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function normalizeKey(value) {
  return String(value || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}
function deLeet(value) {
  return normalizeKey(value)
    .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e')
    .replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/8/g, 'b');
}
function cleanCandidate(value) {
  return String(value || '').trim().replace(/^[<("']+/, '').replace(/[>)"',.;!?]+$/, '');
}
function extractUrls(text) {
  var input = String(text || '');
  var found = [];
  var seen = {};
  var pattern = /(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:com\.pk|org\.pk|gov\.pk|net\.pk|pk|com|org|net|info|xyz|top|click|online|site|live|buzz|icu|monster|quest|cfd|sbs|rest|gq|tk|ml|ga|cf|io|co|me|app|dev)(?:\/[^\s<>"']*)?/gi;
  var match;
  while ((match = pattern.exec(input)) !== null) {
    var candidate = cleanCandidate(match[0]);
    var before = input.slice(Math.max(0, match.index - 1), match.index);
    if (!candidate || before === '@') continue;
    var key = candidate.toLowerCase();
    if (!seen[key]) { seen[key] = true; found.push(candidate); }
  }
  return found;
}
function parseUrl(raw) {
  var text = cleanCandidate(raw);
  if (!text) return null;
  var withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : 'https://' + text.replace(/^\/\//, '');
  try {
    var url = new URL(withScheme);
    if (!url.hostname || (url.hostname.indexOf('.') === -1 && url.hostname !== 'localhost')) return null;
    return url;
  } catch (e) {
    return null;
  }
}
function hostMatches(host, domain) {
  return host === domain || host.endsWith('.' + domain);
}
function scoreBand(score) {
  if (score >= 55) return 'danger';
  if (score >= 25) return 'caution';
  return 'safe';
}
function finding(level, points, titleUr, titleEn, detailUr, detailEn) {
  return { level: level, points: points, title: { ur: titleUr, en: titleEn }, detail: { ur: detailUr, en: detailEn } };
}

function analyzeUrl(rawInput) {
  var raw = cleanCandidate(rawInput);
  var url = parseUrl(raw);
  var findings = [];
  var score = 0;
  function add(level, points, titleUr, titleEn, detailUr, detailEn) {
    findings.push(finding(level, points, titleUr, titleEn, detailUr, detailEn));
    score += points;
  }

  if (!url) {
    add('danger', 70,
      'Link sahi surat mein nahi hai', 'This does not look like a valid link',
      'Ye address theek tareeqay se parha nahi ja saka. Aise adhooray ya ajeeb link par click na karo, bhejne walay se asal website ka naam poochho.',
      'This address could not be read properly. Do not click an incomplete or strange link; ask the sender for the real website name.');
    return { ok: false, input: raw, url: raw, host: '', score: 70, verdict: 'danger', findings: findings };
  }

  var host = url.hostname.toLowerCase().replace(/\.$/, '');
  var bareHost = host.replace(/^www\./, '');
  var pathQuery = '';
  try { pathQuery = decodeURIComponent(url.pathname + ' ' + url.search); } catch (e) { pathQuery = url.pathname + ' ' + url.search; }
  var fullText = (host + ' ' + pathQuery).toLowerCase();
  var hostKey = normalizeKey(bareHost);
  var allKey = normalizeKey(host + pathQuery);
  var deLeetHost = deLeet(bareHost);

  var officialBrand = null;
  BRANDS.forEach(function (brand) {
    if (brand.domains.some(function (domain) { return hostMatches(bareHost, domain); })) officialBrand = brand;
  });

  if (url.protocol === 'https:') {
    add('good', 0, 'HTTPS hai', 'HTTPS is present',
      'Link https se shuru hota hai, jo ek achi nishani hai. Lekin sirf https honay se website asal nahi ho jati, baqi nishaniyan bhi dekho.',
      'The link uses HTTPS, which is a good sign. HTTPS alone does not prove a site is genuine, so check the other signs too.');
  } else {
    add('danger', 25, 'HTTPS nahi hai', 'No HTTPS',
      'Ye link http hai, https nahi. Bank, wallet ya login wali asal website aam tor par https use karti hai. Is par apni maloomat mat do.',
      'This link uses HTTP instead of HTTPS. A real bank, wallet or login site normally uses HTTPS. Do not enter personal information here.');
  }

  if (officialBrand) {
    add('good', 0, 'Asal official address lagta hai', 'This looks like the official address',
      'Ye address ' + officialBrand.name + ' ke asal domain se match karta hai. Phir bhi PIN, password aur OTP kisi ko mat do.',
      'This address matches the official domain for ' + officialBrand.name + '. Still, never share your PIN, password or OTP with anyone.');
  }

  var impersonated = [];
  BRANDS.forEach(function (brand) {
    if (officialBrand && brand !== officialBrand) {
      var officialKeys = officialBrand.keys.join(' ');
      var overlaps = brand.keys.some(function (key) { return officialKeys.indexOf(key) !== -1 || key.indexOf(officialBrand.keys[0]) !== -1; });
      if (overlaps) return;
    }
    var isOfficial = brand.domains.some(function (domain) { return hostMatches(bareHost, domain); });
    if (isOfficial) return;
    var inHost = brand.keys.some(function (key) { return hostKey.indexOf(key) !== -1; });
    var inPath = brand.keys.some(function (key) { return normalizeKey(pathQuery).indexOf(key) !== -1; });
    var lookalike = brand.keys.some(function (key) { return deLeetHost.indexOf(key) !== -1 && hostKey.indexOf(key) === -1; });
    if (inHost || inPath || lookalike) impersonated.push({ brand: brand, inHost: inHost, inPath: inPath, lookalike: lookalike });
  });
  impersonated.sort(function (a, b) { return b.brand.keys[0].length - a.brand.keys[0].length; });
  if (impersonated.length) {
    var hit = impersonated[0];
    add('danger', hit.inHost || hit.lookalike ? 45 : 35,
      hit.brand.name + ' ke naam ki nakal lagti hai', 'This looks like ' + hit.brand.name + ' impersonation',
      'Link mein ' + hit.brand.name + ' ka naam hai lekin address asal official domain (' + hit.brand.domains.join(' / ') + ') nahi hai. Scam wale isi tarah mashhoor naam use karke dhoka dete hain.',
      'The link uses the ' + hit.brand.name + ' name, but the address is not the official domain (' + hit.brand.domains.join(' / ') + '). Scammers use famous names this way to trick people.');
    if (hit.lookalike) {
      add('danger', 15, 'Naam mein number mila kar nakal ki gayi hai', 'Digits are used to imitate a brand name',
        'Address mein haroof ki jagah miltay jultay number use huay hain, jaise o ki jagah 0 ya l ki jagah 1. Ye nakli website ki wazeh nishani hai.',
        'The address replaces letters with similar-looking digits, such as 0 for o or 1 for l. That is a clear sign of a fake website.');
    }
  }

  var isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.indexOf(':') !== -1;
  if (isIp) {
    add('danger', 35, 'Website ke naam ki jagah number wala address hai', 'The address is a number, not a website name',
      'Asal bank ya company apna naam wala address use karti hai. Sirf number wala address aksar nakli ya chhupai hui website ka hota hai.',
      'A real bank or company uses a named website address. A number-only address is often used by fake or hidden websites.');
  }
  if (host.indexOf('xn--') !== -1) {
    add('danger', 30, 'Chhupa hua khaas code wala address hai', 'Punycode address detected',
      'Address mein xn-- wala code hai. Is tareeqay se doosri zubaan ke haroof asal naam jaisay dikhaye ja sakte hain. Aise link par bharosa na karo.',
      'The address contains xn-- punycode. This can make foreign characters look like a trusted brand name. Do not trust this link.');
  }
  if (SHORTENERS.some(function (domain) { return hostMatches(bareHost, domain); })) {
    add('warn', 25, 'Chhota kiya hua link hai', 'This is a shortened link',
      'Ye link asal address ko chhupa raha hai. Click karne se pehle pata nahi chalta ke ye kahan le jayega. Bhejne walay se asal website ka naam poochho.',
      'This link hides the real destination. You cannot tell where it leads before clicking. Ask the sender for the real website name.');
  }

  var labels = bareHost.split('.').filter(Boolean);
  var tld = labels[labels.length - 1] || '';
  if (SUSPICIOUS_TLDS.indexOf(tld) !== -1) {
    add('warn', 20, 'Address ki ending mashkook hai (.' + tld + ')', 'Suspicious address ending (.' + tld + ')',
      'Scam websites aksar sasti aur ajeeb endings use karti hain, jaise .xyz ya .top. Asal Pakistani bank aur company aam tor par apna mashhoor official address use karti hai.',
      'Scam websites often use cheap, unusual endings such as .xyz or .top. Real Pakistani banks and companies normally use their well-known official address.');
  }
  var subdomainCount = Math.max(0, labels.length - 2);
  if (subdomainCount >= 3) {
    add('warn', 15, 'Address mein bohat zyada hissay hain', 'Too many parts in the address',
      'Address ko lamba aur uljhaya hua banaya gaya hai taake asal naam nazar na aaye. Hamesha aakhir wala asal domain gaur se parho.',
      'The address is made long and confusing so the real name is hard to spot. Always read the final real domain carefully.');
  } else if (subdomainCount === 2) {
    add('warn', 8, 'Address thoda uljhaya hua hai', 'The address is a little confusing',
      'Address mein aam se zyada hissay hain. Click se pehle asal domain ko alag karke parho.',
      'The address has more parts than usual. Read the real domain carefully before clicking.');
  }
  var hyphenCount = (bareHost.match(/-/g) || []).length;
  var digitCount = (bareHost.match(/\d/g) || []).length;
  if (hyphenCount >= 3) {
    add('warn', 12, 'Address mein bohat zyada dash hain', 'Too many hyphens in the address',
      'Nakli websites aksar mashhoor naam ke saath extra alfaaz dash laga kar jod deti hain. Asal address aam tor par chhota aur saaf hota hai.',
      'Fake websites often join extra words to a famous name with hyphens. A real address is usually short and clean.');
  }
  if (digitCount >= 4 && !isIp) {
    add('warn', 10, 'Address mein bohat zyada number hain', 'Too many numbers in the address',
      'Website ke naam mein itne number hona aam baat nahi. Ye nakli ya jaldi mein banai gayi website ki nishani ho sakti hai.',
      'This many numbers in a website name is unusual. It can be a sign of a fake or hastily made website.');
  }
  if (url.username || url.password || /^[^/]*@/.test(raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''))) {
    add('danger', 30, '@ wala dhoka lagta hai', 'Possible @ symbol trick',
      'Link mein @ ka nishan asal address ko chhupa sakta hai. @ se pehle wala hissa asal website nahi hota, asal address @ ke baad aata hai.',
      'The @ symbol can hide the real destination. The part before @ is not the real website; the real address comes after it.');
  }
  if (url.port && url.port !== '80' && url.port !== '443') {
    add('warn', 20, 'Ajeeb port number hai', 'Unusual port number',
      'Address ke saath aam se hat kar port number laga hai. Asal public website par aam tor par aisa nahi hota.',
      'The address uses an unusual port number. A normal public website usually does not do this.');
  }
  if (raw.length > 180) {
    add('warn', 15, 'Link bohat lamba hai', 'The link is very long',
      'Bohat lamba link asal address aur maqsad ko chhupa sakta hai. Aise link ko khaas ehtiyaat se dekho.',
      'A very long link can hide the real address and purpose. Treat it with extra caution.');
  } else if (raw.length > 120) {
    add('warn', 8, 'Link aam se lamba hai', 'The link is longer than usual',
      'Lamba link kabhi kabhi asal address chhupane ke liye use hota hai. Poora address parh kar faisla karo.',
      'A long link is sometimes used to hide the real address. Read the full address before deciding.');
  }

  var lureHits = [];
  LURE_WORDS.forEach(function (word) {
    var pattern = new RegExp('(^|[^a-z0-9])' + word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '[^a-z0-9]+') + '([^a-z0-9]|$)', 'i');
    if (pattern.test(fullText.replace(/[-_]/g, ' '))) lureHits.push(word);
  });
  if (lureHits.length && !officialBrand) {
    var lurePoints = Math.min(30, lureHits.length * 8);
    add(lureHits.length >= 3 ? 'danger' : 'warn', lurePoints,
      'Lalach ya jaldi walay alfaaz hain', 'Lure or urgency words found',
      'Link mein ye alfaaz mile: ' + lureHits.slice(0, 6).join(', ') + '. Scam message aksar inaam, muft paisay ya account band honay ka dar dikha kar jaldi click karwata hai.',
      'These words were found in the link: ' + lureHits.slice(0, 6).join(', ') + '. Scam messages often use prizes, free money or account threats to make you click quickly.');
  }

  var pathname = url.pathname.toLowerCase();
  var extMatch = pathname.match(/\.([a-z0-9]{2,4})(?:$|\?)/);
  var ext = extMatch ? extMatch[1] : '';
  var doubleExt = /\.[a-z0-9]{2,4}\.[a-z0-9]{2,4}$/.test(pathname);
  if (DOWNLOAD_EXTS.indexOf(ext) !== -1) {
    var severe = ['apk','exe','scr','bat','cmd','msi','jar'].indexOf(ext) !== -1;
    add('danger', severe ? 55 : 35,
      'Ye link file download karwayega (.' + ext + ')', 'This link downloads a file (.' + ext + ')',
      'Message se aayi hui app ya file phone mein ja kar tumhari maloomat chura sakti hai. Aisi file download ya install mat karo.',
      'An app or file sent through a message can steal information from your phone. Do not download or install it.');
  }
  if (doubleExt) {
    add('danger', 25, 'File ke naam mein double ending hai', 'Double file extension found',
      'File ka naam asal qisam chhupane ke liye banaya gaya lagta hai. Aisi file bilkul mat kholo.',
      'The file name appears designed to hide its real type. Do not open this file.');
  }

  var freeHost = FREE_HOSTS.filter(function (domain) { return hostMatches(bareHost, domain); })[0];
  if (freeHost) {
    var riskyFree = impersonated.length > 0 || lureHits.length > 0;
    add(riskyFree ? 'danger' : 'warn', riskyFree ? 25 : 8,
      'Muft hosting wala address hai', 'Free-hosting address',
      'Ye website muft hosting (' + freeHost + ') par bani lagti hai. Asal bank ya bari company apni official website use karti hai, muft wala address nahi.',
      'This site appears to use free hosting (' + freeHost + '). A real bank or large company uses its official website, not a free-hosting address.');
  }

  if (!findings.some(function (item) { return item.level === 'danger' || item.level === 'warn'; })) {
    add('good', 0, 'Scam ki aam nishani nahi mili', 'No common scam signs found',
      'Address saaf hai aur is mein nakal, lalach ya chhupay huay link wali aam nishaniyan nahi mili. Phir bhi apni khufiya maloomat kisi ko mat do.',
      'The address looks clean and no common signs of impersonation, lure words or hidden destinations were found. Still, never share secret information.');
  }

  score = Math.max(0, Math.min(100, score));
  return {
    ok: true,
    input: raw,
    url: url.href,
    host: host,
    score: score,
    verdict: scoreBand(score),
    officialBrand: officialBrand ? officialBrand.name : null,
    findings: findings
  };
}

var I18N = {
  ur: {
    navCheck:'Link check karo', navSigns:'Scam ki nishaniyan', navFaq:'Sawal jawab',
    eyebrow:'Pakistan ke liye muft hifazati tool', heroTitle:'Scam Link Checker Pakistan — mashkook link pehle check karo',
    heroSub:'WhatsApp ya SMS par aaya hua link, ya poora message, yahan paste karo. Link Checker bina link khole uski banawat parhega, risk score dega aur Roman Urdu mein batayega ke khatra kahan hai.',
    point1:'Link khulta nahi', point2:'Data browser se bahar nahi jata', point3:'Roman Urdu mashwara',
    checkerTitle:'Link ya message paste karo', checkerSub:'Ek link bhi chalega aur poora SMS ya WhatsApp message bhi. Agar message mein zyada links hain to sab check honge.',
    privacyBadge:'Private check', inputLabel:'Mashkook link ya message', checkButton:'Link check karo', clearButton:'Saaf karo',
    examplesLabel:'Misal try karo:', exampleSafe:'Mehfooz misal', exampleScam:'Scam jaisi misal', exampleMessage:'Poora message',
    copyWarning:'Warning copy karo', shareWhatsapp:'Ghar walon ko WhatsApp par bhejo', historyTitle:'Pichli checks', clearHistory:'History saaf karo',
    learnKicker:'Pehchan seekho', signsTitle:'Scam link ki aam nishaniyan',
    signsIntro:'Scam wale aksar mashhoor naam ki nakal karte hain. JazzCash, Easypaisa, bank, Daraz, BISP ya kisi sarkari idaray ka naam dekh kar foran bharosa na karo. Asal cheez website ka address hai. Agar naam ghalat likha hai, aakhir mein ajeeb si ending hai, ya link mein inaam, free paisay, account band honay aur foran verify karne ki dhamki hai, to ruk jao aur pehle check karo.',
    sign1Title:'Naam ki nakal', sign1Text:'Asal naam ke saath extra alfaaz, ghalat spelling ya number mila diye jate hain taake link asal lage. Hamesha poora address gaur se parho, sirf shuru wala naam na dekho.',
    sign2Title:'Jaldi aur lalach', sign2Text:'Inaam jeet gaye, muft paisay, account band ho jayega, abhi verify karo. Scam wala chahta hai ke tum sochay baghair click kar do. Jitni zyada jaldi, utna zyada shak.',
    sign3Title:'PIN ya OTP ki maang', sign3Text:'Koi asal bank ya company tumhara PIN, password ya OTP nahi maangti. Jo link ya banda ye maange, wohi sab se bari nishani hai ke ruk jao aur kuch na do.',
    sign4Title:'App download ka lalach', sign4Text:'Link se seedha APK ya file download karwana khatarnak hai. Aisi file phone mein ja kar tumhari maloomat chura sakti hai. App hamesha Play Store ya asal website se lo.',
    adviceKicker:'Agar shak ho to', adviceTitle:'Ye teen kaam hamesha yaad rakho',
    advice1:'Link par click karne se pehle ruk kar address parho aur yahan check karo.',
    advice2:'PIN, password aur OTP kisi ko mat do, chahe saamne wala khud ko bank wala hi kyun na kahay.',
    advice3:'Shak ho to bank ya company ko unke asal number par khud call karo, message mein diye gaye number par nahi.',
    howKicker:'Tool ka tareeqa', howTitle:'Link Checker kaam kaise karta hai?',
    howText1:'Ye tool link ko kholta nahi aur website par jata bhi nahi. Ye sirf link ki likhai aur banawat ko parhta hai, bilkul aise jaise koi tajurba kaar banda address dekh kar shak kar leta hai. Tool mashhoor Pakistani brands ke asal addresses se muqabla karta hai, ajeeb endings, chhupay huay chhotay links, number walay address, lalach walay alfaaz aur khatarnak download files ko pakarta hai.',
    howText2:'Har nishani ke number miltay hain aur aakhir mein risk score banta hai. Sabz ka matlab hai ke link mehfooz lagta hai, peela matlab ehtiyaat karo, aur laal matlab khatra hai, click mat karo. Saath mein har wajah Roman Urdu aur English dono mein samjhai jati hai taake ghar ke baray bhi asani se samajh saken. Tumhara paste kiya hua link tumhare browser se bahar nahi jata.',
    faqKicker:'Aam sawal', faqTitle:'Sawal jawab',
    faq1Q:'Kya ye tool link khol kar check karta hai?', faq1A:'Nahi. Link khulta hi nahi. Tool sirf address ki banawat parhta hai, is liye mashkook link yahan paste karna mehfooz hai.',
    faq2Q:'Agar tool sabz rang de to kya link pakka mehfooz hai?', faq2A:'Pakka guarantee koi tool nahi de sakta. Sabz ka matlab hai ke link mein scam ki aam nishaniyan nahi mili. Phir bhi PIN, password aur OTP kabhi kisi ko mat do.',
    faq3Q:'Poora SMS ya WhatsApp message paste kar sakta hun?', faq3A:'Haan. Poora message paste kar do. Tool us mein se links nikaal kar har link ko alag alag check kar dega.',
    faq4Q:'Mera link ya data kahan save hota hai?', faq4A:'Kahin server par nahi. Check tumhare browser mein hota hai. Sirf pichli checks ki chhoti history tumhare apne browser mein rehti hai, jo tum kabhi bhi saaf kar sakte ho.',
    faq5Q:'Agar asal bank ka link bhi warning de de to?', faq5A:'Kabhi kabhi asal link par bhi ehtiyaat ki warning aa sakti hai. Aisi surat mein link par click karne ke bajaye bank ki asal app kholo ya card ke peeche diye gaye number par khud call karo.',
    faq6Q:'Check if a link is safe — kaise pata chale ke link mehfooz hai?', faq6A:'Asal domain, https, saaf spelling aur lalach walay alfaaz ki ghair maujoodgi achi nishaniyan hain. Link Checker ye sab parh kar risk score aur wajah deta hai, lekin final ehtiyaat phir bhi zaroori hai.',
    faq7Q:'Fake JazzCash ya Easypaisa link kaise pehchanein?', faq7A:'Address mein naam ke saath extra alfaaz, ghalat spelling, ajeeb ending ya inaam ka lalach ho to shak karo. Asal JazzCash aur Easypaisa ke official domains se address mila kar dekho, aur PIN ya OTP kabhi mat do.',
    footerText:'— Abdul Hanan ka muft student portfolio project, Pakistan ke logo ko online scam se bachane ke liye.',
    footerNote:'Ye tool sirf rehnumai deta hai, guarantee nahi. Apna PIN, password aur OTP kabhi kisi ko mat do.',
    emptyTitle:'Pehle link paste karo', emptyText:'Upar mashkook link ya poora message paste karke “Link check karo” dabao.',
    noLinkTitle:'Is message mein link nahi mila', noLinkText:'Poora message dobara dekho aur link wala hissa paste karo. Agar message mein sirf number par call karne ko kaha gaya hai to woh number bhi mashkook ho sakta hai.',
    riskScore:'Risk score', safe:'Mehfooz lagta hai', caution:'Ehtiyaat karo', danger:'Khatra hai — click mat karo',
    safeHeadline:'Ye link mehfooz lagta hai', cautionHeadline:'Is link par ehtiyaat karo', dangerHeadline:'Ye link khatarnak lagta hai',
    checkedLink:'Check kiya gaya link', reasons:'Wajah aur nishaniyan', advice:'Mashwara',
    safeAdvice:'Phir bhi apna PIN, password aur OTP kisi ko mat do. Agar paisay ya account ki baat hai to asal app ya official website khud khol kar dekho.',
    cautionAdvice:'Is link par apni maloomat mat do. Bhejne walay se asal website ka naam poochho, ya bank/company ko unke official number par khud call karo.',
    dangerAdvice:'Is link par click mat karo aur is se koi file download mat karo. Message delete kar do aur ghar walon ko bhi bata do ke ye link mashkook hai.',
    copied:'Warning copy ho gayi hai', copyFailed:'Copy nahi ho saka, warning khud likh kar bhej do'
  },
  en: {
    navCheck:'Check a link', navSigns:'Scam signs', navFaq:'FAQ',
    eyebrow:'Free safety tool for Pakistan', heroTitle:'Scam Link Checker Pakistan — check if a link is safe',
    heroSub:'Paste a link from WhatsApp or SMS, or the full message. Link Checker reads the structure without opening the link, gives a risk score, and explains the danger in Roman Urdu or English.',
    point1:'The link is never opened', point2:'Data stays in your browser', point3:'Advice in Roman Urdu',
    checkerTitle:'Paste a link or message', checkerSub:'One link works, and so does a full SMS or WhatsApp message. If the message contains several links, each one will be checked.',
    privacyBadge:'Private check', inputLabel:'Suspicious link or message', checkButton:'Check link', clearButton:'Clear',
    examplesLabel:'Try an example:', exampleSafe:'Safe example', exampleScam:'Scam-like example', exampleMessage:'Full message',
    copyWarning:'Copy warning', shareWhatsapp:'Send to family on WhatsApp', historyTitle:'Recent checks', clearHistory:'Clear history',
    learnKicker:'Learn the signs', signsTitle:'Common signs of a scam link',
    signsIntro:'Scammers often imitate famous names. Do not trust a link just because it mentions JazzCash, Easypaisa, a bank, Daraz, BISP or a government department. The real website address is what matters. If the name is misspelled, the ending looks strange, or the link promises a prize, free money or threatens to block your account unless you verify immediately, stop and check first.',
    sign1Title:'Brand impersonation', sign1Text:'Extra words, wrong spelling or digits are added to a famous name to make the link look real. Always read the full address, not just the name at the start.',
    sign2Title:'Urgency and greed', sign2Text:'You won a prize, free money, your account will be blocked, verify now. A scammer wants you to click without thinking. The more urgency, the more suspicion.',
    sign3Title:'Asking for PIN or OTP', sign3Text:'No real bank or company asks for your PIN, password or OTP. Any link or person asking for these is the clearest sign to stop and share nothing.',
    sign4Title:'App download bait', sign4Text:'A link that directly downloads an APK or file is dangerous. Such a file can steal information from your phone. Get apps only from the Play Store or the official website.',
    adviceKicker:'If you are unsure', adviceTitle:'Always remember these three things',
    advice1:'Before clicking, stop, read the address and check it here.',
    advice2:'Never share your PIN, password or OTP, even if the person claims to be from your bank.',
    advice3:'If unsure, call the bank or company yourself on their official number, not the number in the message.',
    howKicker:'How the tool works', howTitle:'How does Link Checker work?',
    howText1:'This tool never opens the link or visits the website. It only reads the spelling and structure of the address, much like an experienced person spotting danger from the address itself. It compares against official Pakistani brand domains and detects strange endings, hidden shortened links, number-only addresses, lure words and dangerous download files.',
    howText2:'Each sign adds points and produces a risk score. Green means the link looks safe, yellow means be careful, and red means danger, do not click. Every reason is explained in Roman Urdu and English so older family members can understand too. The link you paste never leaves your browser.',
    faqKicker:'Common questions', faqTitle:'Frequently asked questions',
    faq1Q:'Does this tool open the link to check it?', faq1A:'No. The link is never opened. The tool only reads the structure of the address, so pasting a suspicious link here is safe.',
    faq2Q:'If the tool shows green, is the link guaranteed safe?', faq2A:'No tool can guarantee that. Green means no common scam signs were found. Still, never share your PIN, password or OTP with anyone.',
    faq3Q:'Can I paste a full SMS or WhatsApp message?', faq3A:'Yes. Paste the full message. The tool will extract the links and check each one separately.',
    faq4Q:'Where is my link or data stored?', faq4A:'Nowhere on a server. The check happens in your browser. Only a small recent-checks history stays in your own browser, and you can clear it any time.',
    faq5Q:'What if a real bank link also gets a warning?', faq5A:'Sometimes a real link can still receive a caution warning. In that case, open the bank’s official app yourself or call the number on the back of your card instead of clicking.',
    faq6Q:'How can I check if a link is safe?', faq6A:'An official domain, HTTPS, clean spelling and no lure words are good signs. Link Checker reads these signs and gives a risk score with reasons, but final caution is still important.',
    faq7Q:'How can I spot a fake JazzCash or Easypaisa link?', faq7A:'Be suspicious if the address adds extra words to the brand name, misspells it, uses a strange ending or promises a prize. Compare it with the official JazzCash and Easypaisa domains, and never share a PIN or OTP.',
    footerText:'— a free student portfolio project by Abdul Hanan, made to protect people in Pakistan from online scams.',
    footerNote:'This tool gives guidance, not a guarantee. Never share your PIN, password or OTP with anyone.',
    emptyTitle:'Paste a link first', emptyText:'Paste a suspicious link or full message above, then press “Check link”.',
    noLinkTitle:'No link found in this message', noLinkText:'Check the message again and paste the part containing the link. If it only asks you to call a number, that number may also be suspicious.',
    riskScore:'Risk score', safe:'Looks safe', caution:'Be careful', danger:'Danger — do not click',
    safeHeadline:'This link looks safe', cautionHeadline:'Be careful with this link', dangerHeadline:'This link looks dangerous',
    checkedLink:'Checked link', reasons:'Reasons and signs', advice:'Advice',
    safeAdvice:'Still, never share your PIN, password or OTP. If money or your account is involved, open the official app or website yourself.',
    cautionAdvice:'Do not enter personal information on this link. Ask the sender for the real website name, or call the bank/company yourself on their official number.',
    dangerAdvice:'Do not click this link and do not download any file from it. Delete the message and warn your family that this link is suspicious.',
    copied:'Warning copied', copyFailed:'Copy failed; please write and send the warning yourself'
  }
};

function verdictText(verdict, lang) {
  var t = I18N[lang] || I18N.ur;
  if (verdict === 'danger') return { badge: t.danger, headline: t.dangerHeadline, advice: t.dangerAdvice, icon: '!' };
  if (verdict === 'caution') return { badge: t.caution, headline: t.cautionHeadline, advice: t.cautionAdvice, icon: '!' };
  return { badge: t.safe, headline: t.safeHeadline, advice: t.safeAdvice, icon: '✓' };
}
function warningText(result, lang) {
  var v = verdictText(result.verdict, lang);
  if (lang === 'en') {
    return 'Warning: I checked this link with Link Checker. Result: ' + v.badge + ' (risk score ' + result.score + '/100). Link: ' + result.input + ' — please do not click it or share any PIN/OTP. Check suspicious links first: https://abdulhanan-ai.github.io/link-checker/';
  }
  return 'Khabardar: Main ne ye link Link Checker se check kiya hai. Nateeja: ' + v.badge + ' (risk score ' + result.score + '/100). Link: ' + result.input + ' — is par click mat karna aur PIN/OTP kisi ko mat dena. Mashkook link pehle yahan check karo: https://abdulhanan-ai.github.io/link-checker/';
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { analyzeUrl: analyzeUrl, extractUrls: extractUrls, parseUrl: parseUrl, scoreBand: scoreBand, escapeHtml: escapeHtml, warningText: warningText, BRANDS: BRANDS };
}

if (typeof document !== 'undefined') {
  var state = { lang: 'ur', results: [] };
  try { state.lang = localStorage.getItem('link-checker-lang') || 'ur'; } catch (e) {}
  if (state.lang !== 'en') state.lang = 'ur';

  function $(selector) { return document.querySelector(selector); }
  function t(key) { return (I18N[state.lang] && I18N[state.lang][key]) || I18N.ur[key] || key; }
  function showToast(message) {
    var toast = document.querySelector('.toast');
    if (!toast) { toast = document.createElement('div'); toast.className = 'toast'; document.body.appendChild(toast); }
    toast.textContent = message;
    toast.classList.add('show');
    setTimeout(function () { toast.classList.remove('show'); }, 2600);
  }
  function applyLanguage() {
    document.documentElement.lang = state.lang === 'en' ? 'en' : 'ur';
    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      var key = el.getAttribute('data-i18n');
      if (I18N[state.lang][key]) el.textContent = I18N[state.lang][key];
    });
    $('#langUr').classList.toggle('active', state.lang === 'ur');
    $('#langEn').classList.toggle('active', state.lang === 'en');
    $('#langUr').setAttribute('aria-pressed', state.lang === 'ur' ? 'true' : 'false');
    $('#langEn').setAttribute('aria-pressed', state.lang === 'en' ? 'true' : 'false');
    $('#linkInput').placeholder = state.lang === 'en'
      ? 'Example: https://jazzcash-inaam-prize.xyz/claim'
      : 'Misal: https://jazzcash-inaam-prize.xyz/claim';
    try { localStorage.setItem('link-checker-lang', state.lang); } catch (e) {}
    if (state.results.length) renderResults(state.results, false);
    renderHistory();
  }
  function findingIcon(level) {
    if (level === 'good') return '✓';
    if (level === 'info') return 'i';
    return '!';
  }
  function renderResult(result) {
    var v = verdictText(result.verdict, state.lang);
    var findings = result.findings.map(function (item) {
      return '<li class="finding ' + item.level + '"><span class="finding-icon" aria-hidden="true">' + findingIcon(item.level) + '</span><div><strong>' +
        escapeHtml(item.title[state.lang]) + '</strong><p>' + escapeHtml(item.detail[state.lang]) + '</p></div></li>';
    }).join('');
    return '<article class="result-card ' + result.verdict + '">' +
      '<div class="result-top">' +
        '<div class="score-ring" style="--score:' + result.score + '" aria-label="' + escapeHtml(t('riskScore')) + ' ' + result.score + ' / 100"><div class="score-inner"><span class="score-number">' + result.score + '</span><span class="score-label">/ 100</span></div></div>' +
        '<div><span class="verdict ' + result.verdict + '">' + escapeHtml(v.badge) + '</span>' +
        '<h3>' + escapeHtml(v.headline) + '</h3>' +
        '<p class="checked-url"><strong>' + escapeHtml(t('checkedLink')) + ':</strong> ' + escapeHtml(result.input) + '</p></div>' +
      '</div>' +
      '<div class="meter" aria-hidden="true"><div class="meter-fill" style="width:' + result.score + '%"></div></div>' +
      '<div class="meter-labels"><span>' + escapeHtml(t('safe')) + '</span><span>' + escapeHtml(t('caution')) + '</span><span>' + escapeHtml(t('danger')) + '</span></div>' +
      '<h3>' + escapeHtml(t('reasons')) + '</h3><ul class="findings">' + findings + '</ul>' +
      '<div class="advice-box"><strong>' + escapeHtml(t('advice')) + '</strong><p>' + escapeHtml(v.advice) + '</p></div>' +
    '</article>';
  }
  function worstResult(results) {
    return results.slice().sort(function (a, b) { return b.score - a.score; })[0];
  }
  function renderResults(results, save) {
    state.results = results;
    $('#resultArea').innerHTML = results.map(renderResult).join('');
    var worst = worstResult(results);
    var share = $('#shareRow');
    share.hidden = false;
    $('#whatsappShare').href = 'https://wa.me/?text=' + encodeURIComponent(warningText(worst, state.lang));
    if (save) saveHistory(results);
  }
  function renderEmpty(titleKey, textKey) {
    state.results = [];
    $('#shareRow').hidden = true;
    $('#resultArea').innerHTML = '<div class="empty-result"><strong>' + escapeHtml(t(titleKey)) + '</strong><p>' + escapeHtml(t(textKey)) + '</p></div>';
  }
  function loadHistory() {
    try { return JSON.parse(localStorage.getItem('link-checker-history') || '[]'); } catch (e) { return []; }
  }
  function saveHistory(results) {
    var history = loadHistory();
    results.forEach(function (result) {
      history = history.filter(function (item) { return item.input !== result.input; });
      history.unshift({ input: result.input, score: result.score, verdict: result.verdict, at: Date.now() });
    });
    history = history.slice(0, 8);
    try { localStorage.setItem('link-checker-history', JSON.stringify(history)); } catch (e) {}
    renderHistory();
  }
  function renderHistory() {
    var history = loadHistory();
    var section = $('#historySection');
    if (!section) return;
    section.hidden = history.length === 0;
    $('#historyList').innerHTML = history.map(function (item, index) {
      return '<button type="button" class="history-item" data-history-index="' + index + '"><span class="history-dot ' + item.verdict + '"></span><span class="history-url">' + escapeHtml(item.input) + '</span><span class="history-score">' + item.score + '/100</span></button>';
    }).join('');
    document.querySelectorAll('[data-history-index]').forEach(function (button) {
      button.addEventListener('click', function () {
        var item = loadHistory()[Number(button.getAttribute('data-history-index'))];
        if (!item) return;
        $('#linkInput').value = item.input;
        runCheck();
        $('#checker').scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    });
  }
  function runCheck() {
    var text = $('#linkInput').value.trim();
    if (!text) { renderEmpty('emptyTitle', 'emptyText'); $('#linkInput').focus(); return; }
    var urls = extractUrls(text);
    if (!urls.length) {
      if (/^[^\s]+$/.test(text)) urls = [text];
      else { renderEmpty('noLinkTitle', 'noLinkText'); return; }
    }
    renderResults(urls.map(analyzeUrl), true);
  }

  document.addEventListener('DOMContentLoaded', function () {
    applyLanguage();
    $('#checkBtn').addEventListener('click', runCheck);
    $('#clearBtn').addEventListener('click', function () {
      $('#linkInput').value = '';
      renderEmpty('emptyTitle', 'emptyText');
      $('#linkInput').focus();
    });
    $('#linkInput').addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') runCheck();
    });
    $('#exampleSafe').addEventListener('click', function () {
      $('#linkInput').value = 'https://www.jazzcash.com.pk/';
      runCheck();
    });
    $('#exampleScam').addEventListener('click', function () {
      $('#linkInput').value = 'https://jazzcash-inaam-prize.xyz/claim-now';
      runCheck();
    });
    $('#exampleMessage').addEventListener('click', function () {
      $('#linkInput').value = state.lang === 'en'
        ? 'Congratulations! You won a JazzCash prize. Verify your account now: https://jazzcash-inaam-prize.xyz/claim-now and do not tell anyone.'
        : 'Mubarak ho! Aap JazzCash inaam jeet gaye hain. Apna account abhi verify karein: https://jazzcash-inaam-prize.xyz/claim-now aur kisi ko na batayein.';
      runCheck();
    });
    $('#langUr').addEventListener('click', function () { state.lang = 'ur'; applyLanguage(); });
    $('#langEn').addEventListener('click', function () { state.lang = 'en'; applyLanguage(); });
    $('#clearHistoryBtn').addEventListener('click', function () {
      try { localStorage.removeItem('link-checker-history'); } catch (e) {}
      renderHistory();
    });
    $('#copyWarningBtn').addEventListener('click', function () {
      if (!state.results.length) return;
      var text = warningText(worstResult(state.results), state.lang);
      function done() { showToast(t('copied')); }
      function failed() { showToast(t('copyFailed')); }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, failed);
      } else {
        var area = document.createElement('textarea');
        area.value = text; area.style.position = 'fixed'; area.style.opacity = '0';
        document.body.appendChild(area); area.select();
        try { document.execCommand('copy') ? done() : failed(); } catch (e) { failed(); }
        document.body.removeChild(area);
      }
    });
  });
}
