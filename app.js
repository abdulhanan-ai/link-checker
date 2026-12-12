'use strict';

/* Link Checker — pure client-side URL structure analysis.
   The suspicious link is never opened or fetched. All checks run locally.
   Detection lists below are internal data only; result text never names
   any specific company or service. */

/* Well-known service name patterns + their official domains (internal only). */
var SERVICE_PATTERNS = [
  { keys: ['jazzcash'], domains: ['jazzcash.com.pk'] },
  { keys: ['easypaisa'], domains: ['easypaisa.com.pk'] },
  { keys: ['meezanbank', 'meezan'], domains: ['meezanbank.com'] },
  { keys: ['hbl'], domains: ['hbl.com'] },
  { keys: ['ubl'], domains: ['ubldigital.com', 'ubl.com.pk'] },
  { keys: ['mcb'], domains: ['mcb.com.pk'] },
  { keys: ['alliedbank'], domains: ['abl.com'] },
  { keys: ['bankalfalah', 'alfalah'], domains: ['bankalfalah.com'] },
  { keys: ['daraz'], domains: ['daraz.pk'] },
  { keys: ['fbr'], domains: ['fbr.gov.pk'] },
  { keys: ['nadra'], domains: ['nadra.gov.pk'] },
  { keys: ['bisp', 'ehsaas'], domains: ['bisp.gov.pk', 'pass.gov.pk'] },
  { keys: ['ptcl'], domains: ['ptcl.com.pk'] },
  { keys: ['jazz'], domains: ['jazz.com.pk'] },
  { keys: ['telenor'], domains: ['telenor.com.pk'] },
  { keys: ['zong'], domains: ['zong.com.pk'] },
  { keys: ['ufone'], domains: ['ufone.com'] },
  { keys: ['statebank'], domains: ['sbp.org.pk'] },
  { keys: ['pakpost', 'pakistanpost'], domains: ['pakpost.gov.pk'] },
  { keys: ['tcs'], domains: ['tcs.com.pk'] },
  { keys: ['leopardscourier', 'leopards'], domains: ['leopardscourier.com'] },
  { keys: ['paypal'], domains: ['paypal.com'] },
  { keys: ['google'], domains: ['google.com'] },
  { keys: ['microsoft'], domains: ['microsoft.com'] },
  { keys: ['apple'], domains: ['apple.com'] },
  { keys: ['amazon'], domains: ['amazon.com'] },
  { keys: ['facebook'], domains: ['facebook.com'] },
  { keys: ['instagram'], domains: ['instagram.com'] },
  { keys: ['whatsapp'], domains: ['whatsapp.com'] },
  { keys: ['netflix'], domains: ['netflix.com'] },
  { keys: ['binance'], domains: ['binance.com'] },
  { keys: ['outlook'], domains: ['outlook.com', 'outlook.live.com'] },
  { keys: ['yahoo'], domains: ['yahoo.com'] },
  { keys: ['hsbc'], domains: ['hsbc.com','hsbc.co.uk'] },
  { keys: ['barclays'], domains: ['barclays.co.uk','barclays.com'] },
  { keys: ['lloydsbank','lloyds'], domains: ['lloydsbank.com'] },
  { keys: ['natwest'], domains: ['natwest.com'] },
  { keys: ['santander'], domains: ['santander.com','santander.co.uk'] },
  { keys: ['bnpparibas'], domains: ['bnpparibas.com'] },
  { keys: ['deutschebank'], domains: ['db.com','deutsche-bank.de'] },
  { keys: ['ingbank'], domains: ['ing.com','ing.nl'] },
  { keys: ['citibank','citi'], domains: ['citi.com','citibank.com'] },
  { keys: ['jpmorganchase','chasebank'], domains: ['chase.com','jpmorganchase.com'] },
  { keys: ['wellsfargo'], domains: ['wellsfargo.com'] },
  { keys: ['bankofamerica'], domains: ['bankofamerica.com'] },
  { keys: ['capitalone'], domains: ['capitalone.com'] },
  { keys: ['goldmansachs'], domains: ['goldmansachs.com'] },
  { keys: ['rbcroyalbank','royalbank'], domains: ['rbc.com','rbcroyalbank.com'] },
  { keys: ['scotiabank'], domains: ['scotiabank.com'] },
  { keys: ['commbank'], domains: ['commbank.com.au'] },
  { keys: ['westpac'], domains: ['westpac.com.au'] },
  { keys: ['dbsbank'], domains: ['dbs.com','dbs.com.sg'] },
  { keys: ['maybank'], domains: ['maybank.com','maybank2u.com.my'] },
  { keys: ['cimb'], domains: ['cimb.com','cimbclicks.com.my'] },
  { keys: ['hdfcbank'], domains: ['hdfcbank.com'] },
  { keys: ['icicibank'], domains: ['icicibank.com'] },
  { keys: ['axisbank'], domains: ['axisbank.com'] },
  { keys: ['kotakbank','kotak'], domains: ['kotak.com'] },
  { keys: ['emiratesnbd'], domains: ['emiratesnbd.com'] },
  { keys: ['alrajhibank','alrajhi'], domains: ['alrajhibank.com.sa'] },
  { keys: ['qnb'], domains: ['qnb.com'] },
  { keys: ['visa'], domains: ['visa.com'] },
  { keys: ['mastercard'], domains: ['mastercard.com'] },
  { keys: ['americanexpress','amex'], domains: ['americanexpress.com'] },
  { keys: ['wise'], domains: ['wise.com'] },
  { keys: ['revolut'], domains: ['revolut.com'] },
  { keys: ['cashapp'], domains: ['cash.app'] },
  { keys: ['venmo'], domains: ['venmo.com'] },
  { keys: ['skrill'], domains: ['skrill.com'] },
  { keys: ['neteller'], domains: ['neteller.com'] },
  { keys: ['payoneer'], domains: ['payoneer.com'] },
  { keys: ['stripe'], domains: ['stripe.com'] },
  { keys: ['ebay'], domains: ['ebay.com'] },
  { keys: ['aliexpress'], domains: ['aliexpress.com'] },
  { keys: ['alibaba'], domains: ['alibaba.com'] },
  { keys: ['walmart'], domains: ['walmart.com'] },
  { keys: ['target'], domains: ['target.com'] },
  { keys: ['bestbuy'], domains: ['bestbuy.com'] },
  { keys: ['costco'], domains: ['costco.com'] },
  { keys: ['ikea'], domains: ['ikea.com'] },
  { keys: ['shein'], domains: ['shein.com'] },
  { keys: ['temu'], domains: ['temu.com'] },
  { keys: ['shopee'], domains: ['shopee.com','shopee.sg','shopee.com.my','shopee.co.id','shopee.ph','shopee.co.th','shopee.vn','shopee.com.br'] },
  { keys: ['lazada'], domains: ['lazada.com','lazada.com.my','lazada.sg','lazada.co.id','lazada.com.ph','lazada.co.th','lazada.vn'] },
  { keys: ['flipkart'], domains: ['flipkart.com'] },
  { keys: ['tiktok'], domains: ['tiktok.com'] },
  { keys: ['snapchat'], domains: ['snapchat.com','snap.com'] },
  { keys: ['linkedin'], domains: ['linkedin.com'] },
  { keys: ['pinterest'], domains: ['pinterest.com'] },
  { keys: ['reddit'], domains: ['reddit.com'] },
  { keys: ['telegram'], domains: ['telegram.org','t.me'] },
  { keys: ['discord'], domains: ['discord.com'] },
  { keys: ['twitch'], domains: ['twitch.tv'] },
  { keys: ['spotify'], domains: ['spotify.com'] },
  { keys: ['youtube'], domains: ['youtube.com'] },
  { keys: ['twitter'], domains: ['twitter.com','x.com'] },
  { keys: ['adobe'], domains: ['adobe.com'] },
  { keys: ['samsung'], domains: ['samsung.com'] },
  { keys: ['huawei'], domains: ['huawei.com'] },
  { keys: ['xiaomi'], domains: ['xiaomi.com','mi.com'] },
  { keys: ['dropbox'], domains: ['dropbox.com'] },
  { keys: ['zoom'], domains: ['zoom.us','zoom.com'] },
  { keys: ['airbnb'], domains: ['airbnb.com'] },
  { keys: ['booking'], domains: ['booking.com'] },
  { keys: ['expedia'], domains: ['expedia.com'] },
  { keys: ['uber'], domains: ['uber.com'] },
  { keys: ['doordash'], domains: ['doordash.com'] },
  { keys: ['deliveroo'], domains: ['deliveroo.com','deliveroo.co.uk'] },
  { keys: ['dhl'], domains: ['dhl.com'] },
  { keys: ['fedex'], domains: ['fedex.com'] },
  { keys: ['ups'], domains: ['ups.com'] },
  { keys: ['usps'], domains: ['usps.com'] },
  { keys: ['royalmail'], domains: ['royalmail.com'] },
  { keys: ['aramex'], domains: ['aramex.com'] },
  { keys: ['coinbase'], domains: ['coinbase.com'] },
  { keys: ['kraken'], domains: ['kraken.com'] },
  { keys: ['bybit'], domains: ['bybit.com'] },
  { keys: ['kucoin'], domains: ['kucoin.com'] },
  { keys: ['ledger'], domains: ['ledger.com'] },
  { keys: ['trezor'], domains: ['trezor.io'] },
  { keys: ['metamask'], domains: ['metamask.io'] },
  { keys: ['trustwallet'], domains: ['trustwallet.com'] },
  { keys: ['irs'], domains: ['irs.gov'] },
  { keys: ['hmrc'], domains: ['gov.uk'] }
];

var SHORTENERS = ['bit.ly','tinyurl.com','t.co','rb.gy','cutt.ly','shorturl.at','is.gd','v.gd','rebrandly.com','ow.ly','buff.ly','s.id','short.io','tiny.cc','goo.gl','bit.do','mcaf.ee','su.pr','x.co','trib.al','shorte.st','adf.ly','bc.vc','u.to','j.mp','q.gs','po.st','vzturl.com','qr.ae','ity.im','snipr.com','snipurl.com','tr.im','cli.gs','6url.com','short.to','u.bb','yourls.org','x.co','tweez.me','v.gd','dft.ba','qr.net','1url.com','tny.im','shrtco.de','clck.ru','soo.gd','t2m.io','shorturl.com','tiny.pl','rotf.lol','spoo.me','bl.ink','lnkd.in','db.tt','qr.ae','alturl.com','shrinke.me','vurl.com','xlinkz.info'];
var SUSPICIOUS_TLDS = ['xyz','top','click','online','site','live','buzz','icu','monster','quest','cfd','sbs','rest','gq','tk','ml','ga','cf','work','support','zip','mov','cam','bond','cyou','shop','store','fun','vip','wang','loan','men','date','racing','win','bid','stream','download','review','country','kim','science','party','trade','webcam','accountant','faith','cricket','gdn','mom','lol','pro','bar','rest','uno'];
var FREE_HOSTS = ['blogspot.com','wordpress.com','weebly.com','wixsite.com','github.io','netlify.app','vercel.app','firebaseapp.com','web.app','pages.dev','glitch.me','repl.co','replit.dev','sites.google.com','000webhostapp.com','infinityfreeapp.com','rf.gd','epizy.com','byethost.com','awardspace.com','freehostia.com','hostinger.site','carrd.co','notion.site','webflow.io','framer.website','bubbleapps.io','softr.app','glideapps.com'];
var DYNAMIC_DNS = ['duckdns.org','no-ip.com','no-ip.org','no-ip.biz','ddns.net','dynu.com','dyndns.org','changeip.com','afraid.org','freedns.afraid.org','hopto.org','zapto.org','sytes.net','myftp.org','servegame.com','bounceme.net','redirectme.net','ddns.me','dynvpn.de','selfhost.eu','spdns.de','dnsdynamic.org','entrydns.net','nsupdate.info','ydns.eu','duckdns.org','mooo.com','strangled.net','ignorelist.com','chickenkiller.com','crabdance.com','twilightparadox.com','theworkpc.com','dyn-o-saur.com','dnsdojo.com','gotdns.com','homelinux.com','homelinux.net','homeunix.com','homeunix.net','homeunix.org','is-a-geek.com','is-a-geek.net','is-a-geek.org','kicks-ass.net','kicks-ass.org','podzone.net','podzone.org','servebbs.com','servebbs.net','servebbs.org','serveftp.net','serveftp.org','servegame.org','servemp3.com','servepics.com','servequake.com','shacknet.nu','simple-url.com','stufftoread.com','webhop.net','webhop.org'];
var TWO_PART_SUFFIXES = ['com.pk','org.pk','gov.pk','net.pk','edu.pk','co.uk','org.uk','gov.uk','ac.uk','com.au','net.au','org.au','co.nz','com.br','com.cn','com.tw','com.hk','com.sg','com.my','co.in','com.in','net.in','org.in','co.jp','co.kr','com.mx','com.ar','com.co','com.pe','com.ve','co.za','com.ng','com.eg','com.sa','com.ae','com.qa','com.kw','com.bd','com.np','com.lk','co.id','com.ph','com.vn','com.th','com.tr','com.pl','com.ru','com.ua','co.il','com.gr','com.pt','com.es','com.it','co.ke','com.gh','com.pk','co.jp','or.jp','ne.jp','co.kr','or.kr','com.cn','net.cn','org.cn','gov.cn','com.hk','org.hk','com.tw','org.tw','com.sg','net.sg','org.sg','com.my','net.my','org.my','gov.my','co.id','or.id','web.id','com.ph','net.ph','org.ph','gov.ph','co.th','ac.th','go.th','com.vn','net.vn','org.vn','com.bd','net.bd','org.bd','gov.bd','com.np','net.np','org.np','gov.np','lk','com.lk','co.in','firm.in','net.in','org.in','gen.in','ind.in','ac.in','gov.in','com.au','net.au','org.au','edu.au','gov.au','co.nz','net.nz','org.nz','ac.nz','govt.nz','co.za','org.za','gov.za','com.ng','org.ng','gov.ng','com.eg','org.eg','gov.eg','com.sa','net.sa','org.sa','gov.sa','com.ae','net.ae','org.ae','gov.ae','com.qa','net.qa','org.qa','gov.qa','com.kw','net.kw','org.kw','gov.kw','co.il','org.il','gov.il','ac.il','com.tr','net.tr','org.tr','gov.tr','com.pl','net.pl','org.pl','gov.pl','com.ru','net.ru','org.ru','com.ua','net.ua','org.ua','gov.ua','com.gr','net.gr','org.gr','gov.gr','com.pt','org.pt','gov.pt','com.es','org.es','gob.es','com.it','gov.it','co.ke','or.ke','go.ke','com.gh','org.gh','gov.gh','com.br','net.br','org.br','gov.br','com.mx','org.mx','gob.mx','com.ar','org.ar','gob.ar','com.co','org.co','gov.co','com.pe','org.pe','gob.pe','com.ve','org.ve','gob.ve','com.cl','gob.cl','co.uk','org.uk','gov.uk','ac.uk','me.uk','net.uk','sch.uk','co.jp','co.kr'];
var LURE_WORDS = ['free','prize','winner','won','win','verify','verification','otp','pin','urgent','claim','bonus','gift','lottery','blocked','suspended','login','signin','password','reward','cashback','offer','refund','secure','security','update','confirm','account','banking','wallet','payment','pending','parcel','customs','delivery','support','helpdesk','official','alert','warning','action','required','limited','expires','congratulations','selected','lucky','cash','money','loan','credit','debit','card','kyc','activate','unlock','restore','recover','validate','authenticate','checkout','invoice','billing','tax','government','relief','grant','fund','aid','scheme','gratis','premio','ganador','cuenta','bloqueada','verificar','banco','contrasena','cadeau','compte','bloque','verifiez','gratuit','gagnant','kostenlos','gewinn','konto','gesperrt','passwort','senha','conta','bloqueada','ganhador','hesap','odul','ucretsiz','kazandiniz','sifre','gratuito','vincitore','conto','bloccato','verifica','gratis','winnaar','rekening','geblokkeerd','verifieren','darmowy','nagroda','konto','zablokowane','bezplatny','vyhra','ucet','zablokovan','ingyenes','nyeremeny','szamla','zarolva','gratuit','castigator','cont','blocat','dore','hesab','mukafat','muft','inaam','jeet','mubarak','tasdeeq'];
var PATH_LURE_WORDS = ['login','signin','verify','verification','secure','security','update','confirm','claim','prize','free','urgent','blocked','suspended','password','otp','pin','account','wallet','banking','payment','checkout','billing','invoice','refund','reward','bonus','gift','winner','activate','unlock','recover','validate','kyc','alert'];
var DOWNLOAD_EXTS = ['apk','exe','msi','scr','bat','cmd','ps1','vbs','jar','dmg','pkg','deb','rpm','com','pif','hta','js','jse','wsf','wsh','reg','dll','sys','zip','rar','7z','iso','img','tar','gz','xz'];
var DANGEROUS_SCHEMES = ['javascript','data','file','blob','intent','vbscript','about','chrome','view-source'];
var REDIRECT_PARAMS = ['url','redirect','redirecturl','redirect_url','next','return','returnurl','return_url','goto','target','dest','destination','continue','forward','link','out','ref_url','callback','r','u'];
var SENSITIVE_PARAMS = ['password','passwd','pwd','otp','pin','token','secret','cvv','card','cardnumber','account','username','login','credential','auth','session','apikey','api_key'];
var CONFUSABLES = {'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x','к':'k','м':'m','н':'h','т':'t','в':'b','ѕ':'s','і':'i','ј':'j','ԁ':'d','ɡ':'g','ο':'o','α':'a','е':'e','ρ':'p','τ':'t','ν':'v','κ':'k','χ':'x','ω':'w','ß':'ss','ı':'i','ł':'l','ø':'o','đ':'d','ƒ':'f','ν':'v','μ':'u','π':'n','λ':'a','ε':'e','ι':'i','ο':'o','υ':'u','φ':'o'};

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
    .replace(/0/g, 'o').replace(/1/g, 'l').replace(/!/g, 'i').replace(/3/g, 'e')
    .replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/8/g, 'b')
    .replace(/@/g, 'a').replace(/\$/g, 's');
}
function cleanCandidate(value) {
  return String(value || '').trim().replace(/^[<("']+/, '').replace(/[>)"',.;!?]+$/, '');
}
function extractUrls(text) {
  var input = String(text || '');
  var found = [];
  var seen = {};
  var pattern = /(?:javascript|data|file|blob|intent|vbscript):[^\s<>"']+|(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:com\.pk|org\.pk|gov\.pk|net\.pk|pk|com|org|net|info|xyz|top|click|online|site|live|buzz|icu|monster|quest|cfd|sbs|rest|gq|tk|ml|ga|cf|io|co|me|app|dev|shop|store|site|website|link|click|top|vip|fun|pro|bar|lol|mom|bond|cam)(?:\/[^\s<>"']*)?/gi;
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
function getScheme(raw) {
  var m = String(raw || '').trim().match(/^([a-z][a-z0-9+.-]*):/i);
  return m ? m[1].toLowerCase() : '';
}
function parseUrl(raw) {
  var text = cleanCandidate(raw);
  if (!text) return null;
  var scheme = getScheme(text);
  if (scheme && scheme !== 'http' && scheme !== 'https') return null;
  var withScheme = /^https?:\/\//i.test(text) ? text : 'https://' + text.replace(/^\/\//, '');
  try {
    var url = new URL(withScheme);
    if (!url.hostname || (url.hostname.indexOf('.') === -1 && url.hostname !== 'localhost' && url.hostname.indexOf(':') === -1)) return null;
    return url;
  } catch (e) {
    return null;
  }
}
function rawHostPart(raw) {
  var text = cleanCandidate(raw);
  var rest = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^\/\//, '');
  var authority = rest.split(/[/?#\\]/)[0] || '';
  var at = authority.lastIndexOf('@');
  if (at !== -1) authority = authority.slice(at + 1);
  if (authority.charAt(0) === '[') {
    var close = authority.indexOf(']');
    return close === -1 ? authority : authority.slice(0, close + 1);
  }
  return authority.split(':')[0];
}
function hostMatches(host, domain) {
  return host === domain || host.endsWith('.' + domain);
}
function registrableDomain(host) {
  var labels = String(host || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  var lastTwo = labels.slice(-2).join('.');
  if (TWO_PART_SUFFIXES.indexOf(lastTwo) !== -1) return labels.slice(-3).join('.');
  return labels.slice(-2).join('.');
}
function suffixOf(host) {
  var labels = String(host || '').toLowerCase().split('.').filter(Boolean);
  if (labels.length >= 2 && TWO_PART_SUFFIXES.indexOf(labels.slice(-2).join('.')) !== -1) return labels.slice(-2).join('.');
  return labels[labels.length - 1] || '';
}
function scoreBand(score) {
  if (score >= 55) return 'danger';
  if (score >= 25) return 'caution';
  return 'safe';
}
function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 99;
  var prev = [], cur = [], i, j;
  for (j = 0; j <= b.length; j++) prev[j] = j;
  for (i = 1; i <= a.length; i++) {
    cur[0] = i;
    for (j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1));
    }
    prev = cur.slice();
  }
  return prev[b.length];
}
function shannonEntropy(str) {
  if (!str) return 0;
  var freq = {}, i;
  for (i = 0; i < str.length; i++) freq[str.charAt(i)] = (freq[str.charAt(i)] || 0) + 1;
  var entropy = 0;
  Object.keys(freq).forEach(function (ch) {
    var p = freq[ch] / str.length;
    entropy -= p * (Math.log(p) / Math.LN2);
  });
  return entropy;
}
/* Minimal punycode decoder for display purposes. */
function punycodeDecode(input) {
  var output = [];
  var base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128;
  function adapt(delta, numPoints, firstTime) {
    delta = firstTime ? Math.floor(delta / damp) : Math.floor(delta / 2);
    delta += Math.floor(delta / numPoints);
    var k = 0;
    while (delta > Math.floor((base - tmin) * tmax / 2)) {
      delta = Math.floor(delta / (base - tmin));
      k += base;
    }
    return k + Math.floor((base - tmin + 1) * delta / (delta + skew));
  }
  function digitValue(cp) {
    if (cp >= 48 && cp <= 57) return cp - 22;
    if (cp >= 65 && cp <= 90) return cp - 65;
    if (cp >= 97 && cp <= 122) return cp - 97;
    return base;
  }
  var str = String(input || '');
  var delim = str.lastIndexOf('-');
  var basic = delim === -1 ? '' : str.slice(0, delim);
  var rest = delim === -1 ? str : str.slice(delim + 1);
  for (var b = 0; b < basic.length; b++) output.push(basic.charCodeAt(b));
  var n = initialN, i = 0, bias = initialBias, index = 0;
  while (index < rest.length) {
    var oldi = i, w = 1;
    for (var k = base; ; k += base) {
      if (index >= rest.length) return null;
      var digit = digitValue(rest.charCodeAt(index++));
      if (digit >= base) return null;
      i += digit * w;
      var t = k <= bias ? tmin : (k >= bias + tmax ? tmax : k - bias);
      if (digit < t) break;
      w *= (base - t);
    }
    var outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    if (Math.floor(i / outLen) > 0x10FFFF - n) return null;
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i++;
  }
  try {
    return String.fromCodePoint.apply(null, output);
  } catch (e) {
    return null;
  }
}
function decodeHostDisplay(host) {
  return String(host || '').split('.').map(function (label) {
    if (label.indexOf('xn--') === 0) {
      var decoded = punycodeDecode(label.slice(4));
      return decoded || label;
    }
    return label;
  }).join('.');
}
function scriptOf(ch) {
  var cp = ch.codePointAt(0);
  if (cp < 128) return 'latin';
  if (cp >= 0x0400 && cp <= 0x04FF) return 'cyrillic';
  if (cp >= 0x0370 && cp <= 0x03FF) return 'greek';
  if (cp >= 0x0600 && cp <= 0x06FF) return 'arabic';
  if (cp >= 0x4E00 && cp <= 0x9FFF) return 'cjk';
  if (cp >= 0x3040 && cp <= 0x30FF) return 'japanese';
  if (cp >= 0xAC00 && cp <= 0xD7AF) return 'korean';
  return 'other';
}
function isPrivateIp(host) {
  var m = String(host).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    var a = +m[1], b = +m[2];
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  var h = String(host).toLowerCase();
  return h === '::1' || h.indexOf('fe80:') === 0 || h.indexOf('fc') === 0 || h.indexOf('fd') === 0;
}
function wordHits(text, words) {
  var hay = ' ' + String(text || '').toLowerCase().replace(/[-_./?&=+%#]+/g, ' ') + ' ';
  var hits = [];
  words.forEach(function (word) {
    if (hay.indexOf(' ' + word + ' ') !== -1 || hay.indexOf(' ' + word + 's ') !== -1) hits.push(word);
  });
  return hits;
}

function analyzeUrl(rawInput, contextText) {
  var raw = cleanCandidate(rawInput);
  var findings = [];
  var categoryScores = { domain: 0, imitation: 0, structure: 0, message: 0 };
  var score = 0;
  function add(level, points, category, title, detail) {
    findings.push({ level: level, points: points, category: category, title: title, detail: detail });
    score += points;
    if (categoryScores.hasOwnProperty(category)) categoryScores[category] += points;
  }
  function finish(ok, url, host, official) {
    score = Math.max(0, Math.min(100, Math.round(score)));
    Object.keys(categoryScores).forEach(function (key) {
      categoryScores[key] = Math.max(0, Math.min(100, Math.round(categoryScores[key])));
    });
    var verdict = scoreBand(score);
    var riskFindings = findings.filter(function (f) { return f.level === 'danger' || f.level === 'warn'; }).length;
    var confidence = 'Medium';
    if (official || score >= 80 || riskFindings >= 4) confidence = 'High';
    else if (riskFindings === 0 && score <= 10) confidence = 'High';
    else if (riskFindings <= 1) confidence = 'Medium';
    var steps;
    if (verdict === 'danger') {
      steps = ['Do not click this link and do not download anything from it.',
        'Do not enter a password, PIN, one-time code or card details anywhere it leads.',
        'Delete the message and warn family members who may have received it.',
        'If money or an account is involved, open the official app yourself or call the official number on your card or statement.'];
    } else if (verdict === 'caution') {
      steps = ['Do not enter personal or banking information on this link.',
        'Ask the sender for the real website name, or reach the service through its official app.',
        'Compare the address letter by letter with the official address you already know.',
        'If anything asks for a PIN, password or one-time code, stop immediately.'];
    } else {
      steps = ['No common scam signs were found, but stay alert.',
        'Still never share a PIN, password or one-time code with anyone.',
        'For money or account matters, prefer opening the official app yourself.'];
    }
    return {
      ok: ok, input: raw, url: url ? url.href : raw, host: host || '',
      score: score, verdict: verdict, findings: findings,
      categories: categoryScores, confidence: confidence,
      confidenceNote: 'Confidence: ' + confidence + '. This is a structural assessment of the address and message wording, not a guarantee. The link was not opened.',
      steps: steps, official: !!official
    };
  }

  /* Dangerous schemes: instant danger, never parsed further. */
  var scheme = getScheme(raw);
  if (scheme && DANGEROUS_SCHEMES.indexOf(scheme) !== -1) {
    add('danger', 100, 'structure', 'Dangerous link type (' + scheme + ':)',
      'This is not a normal website address. Links starting with "' + scheme + ':" can run code, open local files or hide content. Never tap or paste this into a browser.');
    return finish(false, null, '', false);
  }
  if (scheme && scheme !== 'http' && scheme !== 'https') {
    add('danger', 60, 'structure', 'Unusual link type (' + scheme + ':)',
      'Normal website links start with http or https. This link uses "' + scheme + ':", which can open another app or hide where it really leads. Treat it as unsafe.');
    return finish(false, null, '', false);
  }

  var url = parseUrl(raw);
  if (!url) {
    add('danger', 70, 'structure', 'This does not look like a valid link',
      'The address could not be read properly. Do not click an incomplete or strange link; ask the sender for the real website name.');
    return finish(false, null, '', false);
  }

  var host = url.hostname.toLowerCase().replace(/\.$/, '');
  var bareHost = host.replace(/^www\./, '');
  var rawHost = rawHostPart(raw);
  var regDomain = registrableDomain(bareHost);
  var suffix = suffixOf(bareHost);
  var labels = bareHost.split('.').filter(Boolean);
  var regLabels = regDomain.split('.').filter(Boolean);
  var subdomainLabels = labels.slice(0, Math.max(0, labels.length - regLabels.length));
  var mainLabel = regLabels[0] || '';
  var pathQuery = '';
  try { pathQuery = decodeURIComponent(url.pathname + ' ' + url.search); } catch (e) { pathQuery = url.pathname + ' ' + url.search; }
  var hostKey = normalizeKey(bareHost);
  var deLeetHost = deLeet(bareHost);
  var domainWords = bareHost.replace(/[-.]/g, ' ');
  var domainLure = wordHits(domainWords, LURE_WORDS);
  var pathLure = wordHits(pathQuery, PATH_LURE_WORDS);

  var official = SERVICE_PATTERNS.some(function (svc) {
    return svc.domains.some(function (domain) { return hostMatches(bareHost, domain); });
  });

  /* --- Protocol --- */
  if (url.protocol === 'https:') {
    add('good', 0, 'domain', 'HTTPS is present (small signal only)',
      'The link uses HTTPS, but that proves very little: most scam websites use HTTPS too, because certificates are free. The verdict comes from the domain, imitation, structure and message checks together — never from HTTPS alone.');
  } else {
    add('warn', 12, 'domain', 'No HTTPS (small signal only)',
      'This link uses HTTP instead of HTTPS. That is a weakness — anything you type could be read in transit — so never enter passwords or payment details here. On its own it does not make a link a scam; the overall verdict weighs every check together.');
  }
  if (official) {
    add('good', 0, 'imitation', 'This matches an official website address',
      'The domain matches the official address of a well-known service. Still, never share a PIN, password or one-time code with anyone.');
  }

  /* --- Raw-text tricks --- */
  if (raw.indexOf('\\') !== -1) {
    add('danger', 25, 'structure', 'Backslash trick in the address',
      'The link contains backslashes (\\). Browsers may treat them like slashes, which scammers use to disguise the real destination.');
  }
  if (/[\u0000-\u0020\u007f]/.test(raw) || /%09|%0a|%0d/i.test(raw)) {
    add('danger', 25, 'structure', 'Hidden whitespace or control characters',
      'The link contains hidden spaces or control characters. These are used to make a dangerous address look harmless at a glance.');
  }
  if (rawHost.indexOf('%') !== -1) {
    add('danger', 30, 'structure', 'Encoded characters in the website name',
      'The website name itself contains percent-encoding. A genuine address writes its name in plain letters; encoding is used to hide the real name.');
  }
  if (/%25[0-9a-f]{2}/i.test(raw)) {
    add('warn', 18, 'structure', 'Double-encoded characters',
      'Parts of this link are encoded twice. Double encoding is a common way to slip a hidden destination past filters and human eyes.');
  } else if ((raw.match(/%[0-9a-f]{2}/gi) || []).length >= 4) {
    add('warn', 10, 'structure', 'Heavily encoded link',
      'Much of this link is percent-encoded, which makes it hard to read where it really leads. Genuine links are usually readable.');
  }
  var fragment = url.hash ? url.hash.slice(1) : '';
  if (fragment) {
    var fragLure = wordHits(fragment, PATH_LURE_WORDS);
    if (fragLure.length || fragment.length > 40 || fragment.indexOf('@') !== -1 || fragment.indexOf('/') !== -1) {
      add('warn', 15, 'structure', 'Suspicious content hidden after #',
        'Text after the # symbol can hide instructions or a fake destination that is easy to overlook. This link hides "' + fragment.slice(0, 40) + '" there.');
    }
  }
  if (url.username || url.password || /^[^/?#]*@/.test(raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''))) {
    add('danger', 35, 'structure', 'Possible @ symbol trick',
      'The @ symbol can hide the real destination. Everything before @ is decoration; the real website is the part after it, which here is "' + host + '".');
  }
  if (url.port && url.port !== '80' && url.port !== '443') {
    add('warn', 20, 'structure', 'Unusual port number',
      'The address uses port ' + url.port + '. A normal public website almost never shows a port number in its link.');
  }
  if (raw.length > 200) {
    add('warn', 15, 'structure', 'The link is very long',
      'A very long link can bury the real address and purpose under extra text. Read the domain part carefully before trusting it.');
  } else if (raw.length > 130) {
    add('warn', 8, 'structure', 'The link is longer than usual',
      'A long link is sometimes used to hide the real address. Read the full address before deciding.');
  }

  /* --- IP hosts, including encoded forms --- */
  var rawHostLower = rawHost.toLowerCase().replace(/^\[|\]$/g, '');
  var isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  var isIpv6 = host.indexOf(':') !== -1;
  var encodedIp = /^\d{6,10}$/.test(rawHostLower) || /^0x[0-9a-f]+$/.test(rawHostLower) ||
    /^(?:0[0-7]+\.){3}0[0-7]+$/.test(rawHostLower) || /^(?:0x[0-9a-f]+\.){3}0x[0-9a-f]+$/i.test(rawHostLower);
  if (encodedIp) {
    add('danger', 40, 'domain', 'Disguised number address',
      'The website "name" is a number written in a disguised form (decimal, octal or hexadecimal). Browsers silently convert it to a raw IP address. Genuine services never hide their address this way.');
  }
  if (isIpv4 || isIpv6) {
    add('danger', 35, 'domain', 'The address is a number, not a website name',
      'A real bank or company uses a named website address. A raw ' + (isIpv6 ? 'IPv6' : 'IP') + ' address is typical of fake, temporary or hidden websites.');
    if (isPrivateIp(host) || host === 'localhost') {
      add('danger', 25, 'domain', 'Private or local network address',
        'This address points inside a private or home network, not to a public website. A link like this should never be sent to you by a real service.');
    }
  }
  if (host === 'localhost' || /\.local$/.test(host) || /\.internal$/.test(host) || /\.lan$/.test(host)) {
    add('danger', 30, 'domain', 'Local network name',
      'This name belongs to a local network, not the public internet. A genuine service would never send you a link like this.');
  }

  /* --- Punycode, homographs, mixed scripts --- */
  if (host.indexOf('xn--') !== -1) {
    var decoded = decodeHostDisplay(host);
    add('danger', 35, 'imitation', 'Disguised international characters (punycode)',
      'The address contains xn-- punycode, which decodes to "' + decoded + '". Look-alike letters from other alphabets can make a fake name appear identical to a trusted one.');
  }
  var rawHostDecoded = rawHost;
  try { rawHostDecoded = decodeURIComponent(rawHost); } catch (e) {}
  var scripts = {};
  var confusableHits = [];
  rawHostDecoded.split('').forEach(function (ch) {
    if (ch === '.' || ch === '-') return;
    scripts[scriptOf(ch)] = true;
    if (CONFUSABLES[ch]) confusableHits.push(ch);
  });
  var scriptNames = Object.keys(scripts).filter(function (s) { return s !== 'latin'; });
  if (scriptNames.length && scripts.latin) {
    add('danger', 35, 'imitation', 'Mixed alphabets in the website name',
      'The name mixes Latin letters with ' + scriptNames.join(' and ') + ' characters. This is the classic homograph trick: foreign letters that look identical to English ones.');
  } else if (scriptNames.length && confusableHits.length) {
    add('warn', 20, 'imitation', 'Look-alike foreign characters',
      'The name is written with characters that closely resemble English letters. Read it very carefully before trusting it.');
  }
  if (confusableHits.length && scriptNames.length) {
    add('warn', 12, 'imitation', 'Confusable characters detected',
      'Some characters in the name are known look-alikes of ordinary English letters, a deliberate imitation technique.');
  }

  /* --- Imitation of well-known services (generic wording only) --- */
  if (!official) {
    var imitation = null;
    SERVICE_PATTERNS.forEach(function (svc) {
      if (imitation) return;
      svc.keys.forEach(function (key) {
        if (imitation) return;
        var shortKey = key.length <= 3;
        var tokens = bareHost.split(/[-.]/).filter(Boolean);
        var exactToken = key.length <= 5;
        var inSubdomain = subdomainLabels.some(function (label) {
          var parts = label.split('-').map(normalizeKey);
          return exactToken ? parts.indexOf(key) !== -1 : normalizeKey(label).indexOf(key) !== -1;
        });
        var mainTokens = mainLabel.split('-').map(normalizeKey);
        var inMain = exactToken
          ? (mainTokens.indexOf(key) !== -1 || normalizeKey(mainLabel) === key)
          : normalizeKey(mainLabel).indexOf(key) !== -1;
        var inPath = !shortKey && normalizeKey(pathQuery).indexOf(key) !== -1;
        var leet = !shortKey && deLeetHost.indexOf(key) !== -1 && hostKey.indexOf(key) === -1;
        var typo = false;
        if (!shortKey && key.length >= 4) {
          tokens.forEach(function (token) {
            var tk = deLeet(token);
            if (tk.length >= 4 && tk !== key && editDistance(tk, key) === 1) typo = true;
            if (tk.length === key.length && tk !== key) {
              var diffs = [];
              for (var ci = 0; ci < tk.length; ci++) if (tk.charAt(ci) !== key.charAt(ci)) diffs.push(ci);
              if (diffs.length === 2 && diffs[1] === diffs[0] + 1 &&
                  tk.charAt(diffs[0]) === key.charAt(diffs[1]) && tk.charAt(diffs[1]) === key.charAt(diffs[0])) typo = true;
            }
            if (key.length >= 7 && tk.length >= 6 && tk !== key && editDistance(tk, key) === 2) typo = true;
          });
        }
        if (inSubdomain) imitation = { kind: 'subdomain' };
        else if (inMain) imitation = { kind: domainLure.length ? 'brand-plus-lure' : 'brand-in-domain' };
        else if (leet) imitation = { kind: 'leet' };
        else if (typo) imitation = { kind: 'typosquat' };
        else if (inPath) imitation = { kind: 'brand-in-path' };
      });
    });
    if (imitation) {
      if (imitation.kind === 'subdomain') {
        add('danger', 50, 'imitation', 'Trusted name hidden in a subdomain',
          'A well-known service name appears at the start of the address, but the real registered domain is "' + regDomain + '". Anything before the real domain is just a label the site owner invented — this is a classic imitation trick.');
      } else if (imitation.kind === 'brand-plus-lure') {
        add('danger', 50, 'imitation', 'Imitates a well-known service, with lure words added',
          'This domain imitates the name of a well-known service and adds words like "' + domainLure.slice(0, 3).join('", "') + '", but it is not that service\'s official website. Scammers build addresses exactly like this.');
      } else if (imitation.kind === 'brand-in-domain') {
        add('danger', 45, 'imitation', 'Imitates a well-known service',
          'This domain imitates the name of a well-known service but is not its official website. The real registered domain here is "' + regDomain + '".');
      } else if (imitation.kind === 'leet') {
        add('danger', 45, 'imitation', 'Look-alike spelling with digits',
          'The domain imitates a well-known service name by swapping letters for similar-looking digits, such as 0 for o or 1 for l. That is a deliberate fake.');
      } else if (imitation.kind === 'typosquat') {
        add('danger', 40, 'imitation', 'Near-miss spelling of a well-known name',
          'The domain is one or two letters away from a well-known service name — an added, removed or swapped letter. This "typosquatting" relies on you not reading carefully.');
      } else if (imitation.kind === 'brand-in-path') {
        add('warn', 28, 'imitation', 'Well-known name used inside the link path',
          'The name of a well-known service appears in the page path, while the actual website is "' + regDomain + '". The path text proves nothing about who owns the site.');
      }
    }
  }

  /* --- Shorteners, free hosting, dynamic DNS --- */
  if (SHORTENERS.some(function (domain) { return hostMatches(bareHost, domain); })) {
    add('warn', 30, 'domain', 'This is a shortened link',
      'The real destination is hidden behind a shortening service. You cannot tell where it leads before clicking, which is why scammers love short links.');
  }
  var dynHost = DYNAMIC_DNS.filter(function (domain) { return hostMatches(bareHost, domain); })[0];
  if (dynHost) {
    var dynRisky = domainLure.length > 0 || pathLure.length > 0;
    add(dynRisky ? 'danger' : 'warn', dynRisky ? 35 : 18, 'domain', 'Dynamic-DNS address',
      'This site sits on a dynamic-DNS service (' + dynHost + '), the kind used to point a free name at a home computer. A real bank or company never operates from an address like this' + (dynRisky ? ', and the lure words around it make it worse.' : '.'));
  }
  var freeHost = FREE_HOSTS.filter(function (domain) { return hostMatches(bareHost, domain); })[0];
  if (freeHost) {
    var freeRisky = domainLure.length > 0 || pathLure.length > 0;
    add(freeRisky ? 'danger' : 'warn', freeRisky ? 30 : 10, 'domain', 'Free-hosting address',
      'This site appears to use free hosting (' + freeHost + '). A real bank or large company uses its own official website, not a free-hosting address' + (freeRisky ? ', and the lure wording here is a further warning.' : '.'));
  }

  /* --- Domain shape --- */
  var tld = labels[labels.length - 1] || '';
  if (SUSPICIOUS_TLDS.indexOf(tld) !== -1 && suffix === tld) {
    add('warn', 20, 'domain', 'Suspicious address ending (.' + tld + ')',
      'Scam websites often use cheap, unusual endings such as .' + tld + ' because they are easy to register in bulk. Established services use their well-known official address.');
  }
  if (subdomainLabels.length >= 3) {
    add('warn', 16, 'domain', 'Too many parts in the address',
      'The address is padded with extra sections so the real domain ("' + regDomain + '") is hard to spot. Always read the registered domain, not the decoration before it.');
  } else if (subdomainLabels.length === 2) {
    add('warn', 8, 'domain', 'The address is a little padded',
      'There are more sections than usual before the real domain ("' + regDomain + '"). Read the registered domain carefully.');
  }
  var hyphenCount = (bareHost.match(/-/g) || []).length;
  if (hyphenCount >= 4) {
    add('warn', 14, 'domain', 'Many hyphens in the address',
      'Fake sites often stitch a trusted-sounding name to extra words with hyphens. A genuine address is usually short and clean.');
  } else if (hyphenCount >= 2) {
    add('warn', 7, 'domain', 'Hyphens in the address',
      'Hyphen-joined extra words are common in imitation addresses. Compare this with the official address you know.');
  }
  var digitCount = (bareHost.match(/\d/g) || []).length;
  if (digitCount >= 5 && !isIpv4) {
    add('warn', 12, 'domain', 'Many numbers in the address',
      'This many digits in a website name is unusual and typical of throwaway or auto-generated scam domains.');
  }
  if (bareHost.length > 45) {
    add('warn', 10, 'domain', 'Very long website name',
      'The domain itself is unusually long, which helps hide the real name among extra words.');
  }
  var mainClean = mainLabel.replace(/[^a-z0-9]/g, '');
  if (mainClean.length >= 10) {
    var vowels = (mainClean.match(/[aeiou]/g) || []).length;
    var vowelRatio = vowels / mainClean.length;
    var entropy = shannonEntropy(mainClean);
    var transitions = 0;
    for (var ti = 1; ti < mainClean.length; ti++) {
      if (/\d/.test(mainClean.charAt(ti)) !== /\d/.test(mainClean.charAt(ti - 1))) transitions++;
    }
    var consonantRun = /[^aeiou0-9]{6,}/.test(mainClean);
    var repeated = /(.)\1\1/.test(mainClean);
    if (vowelRatio < 0.18 || consonantRun) {
      add('warn', 14, 'domain', 'Random-looking domain name',
        'The main name has almost no vowels and reads like random letters, a hallmark of automatically generated scam domains.');
    } else if (entropy > 3.6 && transitions >= 3) {
      add('warn', 12, 'domain', 'Random-looking domain name',
        'The main name mixes letters and digits in a random pattern, typical of throwaway domains registered for short-lived scams.');
    }
    if (repeated) {
      add('warn', 6, 'domain', 'Repeated characters in the name',
        'Tripled letters in a domain often appear when scammers register look-alike variants of a name.');
    }
  }

  /* --- Lure words in domain and path --- */
  if (domainLure.length && !official) {
    var strongDomain = domainLure.filter(function (w) {
      return ['prize','free','winner','claim','bonus','gift','lottery','urgent','blocked','suspended','verify','otp','pin','password','refund','reward'].indexOf(w) !== -1;
    });
    var dPoints = Math.min(35, domainLure.length * 8 + strongDomain.length * 4);
    add(domainLure.length >= 3 ? 'danger' : 'warn', dPoints, 'domain', 'Lure words inside the website name',
      'The domain itself contains: ' + domainLure.slice(0, 6).join(', ') + '. Genuine services do not put prize, free-money or account-threat words in their website name.');
  }
  if (pathLure.length && !official) {
    var pPoints = Math.min(25, pathLure.length * 7);
    add(pathLure.length >= 3 ? 'danger' : 'warn', pPoints, 'structure', 'Pressure words in the link path',
      'The part after the domain contains: ' + pathLure.slice(0, 6).join(', ') + '. Login, verify and claim pages pushed through messages are a standard credential-theft setup.');
  }

  /* --- Query parameters: redirects and sensitive asks --- */
  var params = [];
  try {
    url.searchParams.forEach(function (value, key) { params.push({ key: key.toLowerCase(), value: value }); });
  } catch (e) {}
  var redirectHit = null, sensitiveHit = [];
  params.forEach(function (param) {
    var decodedValue = param.value;
    for (var d = 0; d < 3; d++) {
      try {
        var next = decodeURIComponent(decodedValue);
        if (next === decodedValue) break;
        decodedValue = next;
      } catch (e) { break; }
    }
    if (REDIRECT_PARAMS.indexOf(param.key) !== -1 &&
        (/^https?:\/\//i.test(decodedValue) || /^\/\//.test(decodedValue) || /^[a-z0-9-]+\.[a-z]{2,}/i.test(decodedValue))) {
      var targetHost = '';
      try { targetHost = new URL(/^https?:\/\//i.test(decodedValue) ? decodedValue : 'https://' + decodedValue.replace(/^\/\//, '')).hostname; } catch (e) {}
      if (targetHost && registrableDomain(targetHost) !== regDomain) redirectHit = { key: param.key, target: targetHost };
      else if (!targetHost) redirectHit = { key: param.key, target: decodedValue.slice(0, 60) };
    }
    if (SENSITIVE_PARAMS.indexOf(param.key) !== -1) sensitiveHit.push(param.key);
  });
  if (redirectHit) {
    add('danger', 32, 'structure', 'Hidden redirect to another website',
      'The "' + redirectHit.key + '" parameter quietly sends you to "' + redirectHit.target + '", a different website from the one shown. Open redirects are used to borrow a trusted name for a scam destination.');
  }
  if (sensitiveHit.length) {
    add('danger', 28, 'structure', 'Link asks for secret information',
      'The link carries fields named: ' + sensitiveHit.slice(0, 4).join(', ') + '. A genuine service never asks for a password, PIN or one-time code through a message link.');
  }

  /* --- Downloads --- */
  var pathname = url.pathname.toLowerCase();
  var extMatch = pathname.match(/\.([a-z0-9]{2,5})$/);
  var ext = extMatch ? extMatch[1] : '';
  var doubleExt = /\.[a-z0-9]{2,5}\.[a-z0-9]{2,5}$/.test(pathname);
  if (DOWNLOAD_EXTS.indexOf(ext) !== -1) {
    var severe = ['apk','exe','msi','scr','bat','cmd','ps1','vbs','jar','hta','com','pif','dll'].indexOf(ext) !== -1;
    add('danger', severe ? 55 : 35, 'structure', 'This link downloads a file (.' + ext + ')',
      'An app or file sent through a message can steal information, read messages or empty accounts. Do not download or install it; get apps only from the official store or website.');
  }
  if (doubleExt && DOWNLOAD_EXTS.indexOf(ext) !== -1) {
    add('danger', 25, 'structure', 'Double file extension',
      'The file name stacks two extensions to disguise its real type, such as a document name hiding an app or program. Do not open this file.');
  }

  /* --- Message-context analysis --- */
  var context = String(contextText || '');
  if (context && context.replace(raw, '').trim().length > 15) {
    var msg = context.toLowerCase();
    var msgSignals = [];
    function msgCheck(pattern, label) { if (pattern.test(msg)) msgSignals.push(label); }
    msgCheck(/\b(urgent|immediately|right now|within \d+ (minutes|hours)|last chance|act now|hurry|expires? (today|soon))\b/, 'urgency and time pressure');
    msgCheck(/\b(won|winner|prize|lottery|gift|bonus|free money|reward|congratulations|selected|lucky)\b/, 'prize or free-money promises');
    msgCheck(/\b(account|card|wallet|sim|number).{0,30}(blocked|suspended|closed|deactivated|will be blocked)\b|\b(blocked|suspended)\b.{0,30}\b(account|card|wallet)\b/, 'account-blocked threats');
    msgCheck(/\b(otp|one[- ]time (code|password)|pin|password|cvv|verification code)\b/, 'requests involving a PIN, password or one-time code');
    msgCheck(/\b(do not|don'?t|never) (tell|share|inform) (anyone|anybody)\b|\bkeep (this|it) (secret|confidential)\b/, 'secrecy demands ("do not tell anyone")');
    msgCheck(/\b(verify|confirm|update|validate|reactivate|unlock) (your )?(account|identity|details|information|wallet|card)\b/, 'pressure to verify account details');
    msgCheck(/\b(send|transfer|pay|deposit).{0,25}\b(fee|charges|amount|money|rs\.?|pkr)\b/, 'requests to send money or a fee');
    msgCheck(/\b(dear customer|valued customer|dear user)\b/, 'generic greeting instead of your name');
    msgCheck(/\b(cuenta|compte|konto|conta|hesap|rekening|conto)\b.{0,30}\b(bloqueada|bloque|gesperrt|bloccato|geblokkeerd)\b/, 'account-blocked threats');
    msgCheck(/\b(ganador|gagnant|gewinn|ganhador|vincitore|winnaar|premio|cadeau|odul|kazandiniz)\b/, 'prize or free-money promises');
    if (msgSignals.length) {
      var mPoints = Math.min(40, msgSignals.length * 11);
      add(msgSignals.length >= 3 ? 'danger' : 'warn', mPoints, 'message', 'Scam tactics in the message wording',
        'The message around the link uses: ' + msgSignals.join('; ') + '. These pressure tactics are designed to stop you thinking before you tap.');
    } else {
      add('good', 0, 'message', 'No pressure tactics in the message',
        'The surrounding message does not use urgency, prizes, threats or secrecy demands. That is a calmer sign, though the link itself still matters most.');
    }
  }

  if (!findings.some(function (item) { return item.level === 'danger' || item.level === 'warn'; })) {
    add('good', 0, 'domain', 'No common scam signs found',
      'The address looks clean: no imitation, lure words, hidden destination or disguised characters were detected. Still, never share secret information through a link.');
  }

  return finish(true, url, host, official);
}

function verdictText(verdict) {
  if (verdict === 'danger') return { badge: 'Danger — do not click', headline: 'This link looks dangerous' };
  if (verdict === 'caution') return { badge: 'Be careful', headline: 'Be careful with this link' };
  return { badge: 'Looks safe', headline: 'This link looks safe' };
}
function warningText(result) {
  var v = verdictText(result.verdict);
  return 'Warning: I checked this link with Link Checker. Result: ' + v.badge +
    ' (risk score ' + result.score + '/100). Link: ' + result.input +
    ' — please do not click it or share any PIN, password or one-time code. ' +
    'Check suspicious links first: https://abdulhanan-ai.github.io/link-checker/';
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    analyzeUrl: analyzeUrl, extractUrls: extractUrls, parseUrl: parseUrl,
    scoreBand: scoreBand, escapeHtml: escapeHtml, warningText: warningText,
    registrableDomain: registrableDomain, punycodeDecode: punycodeDecode,
    decodeHostDisplay: decodeHostDisplay, editDistance: editDistance
  };
}

if (typeof document !== 'undefined') {
  var state = { results: [] };
  function $(selector) { return document.querySelector(selector); }
  function showToast(message) {
    var toast = document.querySelector('.toast');
    if (!toast) { toast = document.createElement('div'); toast.className = 'toast'; document.body.appendChild(toast); }
    toast.textContent = message;
    toast.classList.add('show');
    setTimeout(function () { toast.classList.remove('show'); }, 2600);
  }
  function findingIcon(level) {
    if (level === 'good') return '✓';
    if (level === 'info') return 'i';
    return '!';
  }
  function categoryBars(result) {
    var labels = { domain: 'Domain', imitation: 'Imitation', structure: 'Link structure', message: 'Message clues' };
    return '<div class="category-breakdown" aria-label="Risk breakdown by category">' +
      Object.keys(labels).map(function (key) {
        var value = result.categories[key] || 0;
        var band = value >= 40 ? 'danger' : (value >= 15 ? 'caution' : 'safe');
        return '<div class="category-row"><span class="category-label">' + labels[key] + '</span>' +
          '<span class="category-track"><span class="category-fill ' + band + '" style="width:' + value + '%"></span></span>' +
          '<span class="category-value">' + value + '</span></div>';
      }).join('') + '</div>';
  }
  function renderResult(result) {
    var v = verdictText(result.verdict);
    var findings = result.findings.map(function (item) {
      return '<li class="finding ' + item.level + '"><span class="finding-icon" aria-hidden="true">' + findingIcon(item.level) + '</span><div><strong>' +
        escapeHtml(item.title) + '</strong><p>' + escapeHtml(item.detail) + '</p></div></li>';
    }).join('');
    var steps = result.steps.map(function (step) { return '<li>' + escapeHtml(step) + '</li>'; }).join('');
    return '<article class="result-card ' + result.verdict + '">' +
      '<div class="result-top">' +
        '<div class="score-ring" style="--score:' + result.score + '" aria-label="Risk score ' + result.score + ' out of 100"><div class="score-inner"><span class="score-number">' + result.score + '</span><span class="score-label">/ 100</span></div></div>' +
        '<div><span class="verdict ' + result.verdict + '">' + escapeHtml(v.badge) + '</span>' +
        '<h3>' + escapeHtml(v.headline) + '</h3>' +
        '<p class="checked-url"><strong>Checked link:</strong> ' + escapeHtml(result.input) + '</p>' +
        '<p class="confidence-note">' + escapeHtml(result.confidenceNote) + '</p></div>' +
      '</div>' +
      '<div class="meter" aria-hidden="true"><div class="meter-fill" style="width:' + result.score + '%"></div></div>' +
      '<div class="meter-labels"><span>Looks safe</span><span>Be careful</span><span>Danger</span></div>' +
      categoryBars(result) +
      '<h3>Reasons and signs</h3><ul class="findings">' + findings + '</ul>' +
      '<div class="advice-box"><strong>What to do now</strong><ol class="steps-list">' + steps + '</ol></div>' +
    '</article>';
  }
  function worstResult(results) {
    return results.slice().sort(function (a, b) { return b.score - a.score; })[0];
  }
  function renderResults(results, save) {
    state.results = results;
    $('#resultArea').innerHTML = results.map(renderResult).join('');
    var worst = worstResult(results);
    $('#shareRow').hidden = false;
    $('#whatsappShare').href = 'https://wa.me/?text=' + encodeURIComponent(warningText(worst));
    if (save) saveHistory(results);
  }
  function renderEmpty(title, text) {
    state.results = [];
    $('#shareRow').hidden = true;
    $('#resultArea').innerHTML = '<div class="empty-result"><strong>' + escapeHtml(title) + '</strong><p>' + escapeHtml(text) + '</p></div>';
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
    if (!text) {
      renderEmpty('Paste a link first', 'Paste a suspicious link or full message above, then press "Check link".');
      $('#linkInput').focus();
      return;
    }
    var urls = extractUrls(text);
    if (!urls.length) {
      if (/^[^\s]+$/.test(text)) urls = [text];
      else {
        renderEmpty('No link found in this message',
          'Check the message again and paste the part containing the link. If it only asks you to call a number or send a code, treat that as suspicious too.');
        return;
      }
    }
    var context = urls.length === 1 && text !== urls[0] ? text : (text.length > urls.join(' ').length + 15 ? text : '');
    renderResults(urls.map(function (u) { return analyzeUrl(u, context); }), true);
  }

  document.addEventListener('DOMContentLoaded', function () {
    renderHistory();
    $('#checkBtn').addEventListener('click', runCheck);
    $('#clearBtn').addEventListener('click', function () {
      $('#linkInput').value = '';
      renderEmpty('Paste a link first', 'Paste a suspicious link or full message above, then press "Check link".');
      $('#linkInput').focus();
    });
    $('#linkInput').addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') runCheck();
    });
    $('#exampleSafe').addEventListener('click', function () {
      $('#linkInput').value = 'https://example.com';
      runCheck();
    });
    $('#exampleScam').addEventListener('click', function () {
      $('#linkInput').value = 'https://secure-prize-claim.xyz/free-gift';
      runCheck();
    });
    $('#exampleMessage').addEventListener('click', function () {
      $('#linkInput').value = 'Dear customer, your account will be blocked within 24 hours. Verify your account immediately and share the one-time code sent to you. Do not tell anyone. Click here: https://account-verify-secure.top/login';
      runCheck();
    });
    $('#clearHistoryBtn').addEventListener('click', function () {
      try { localStorage.removeItem('link-checker-history'); } catch (e) {}
      renderHistory();
    });
    $('#copyWarningBtn').addEventListener('click', function () {
      if (!state.results.length) return;
      var text = warningText(worstResult(state.results));
      function done() { showToast('Warning copied'); }
      function failed() { showToast('Copy failed; please write and send the warning yourself'); }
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
