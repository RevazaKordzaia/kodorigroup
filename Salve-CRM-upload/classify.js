/* Sorts a listing by what the other side wants, then scores how easy it is for a newcomer with no product.
   Every point is listed in `parts`, and the parts always add up to the score. */

const CLOSED = /დახურულია|შეჩერებულია|განაცხადებს ჯერ არ იღებს|\bclosed\b/i;

/* ideas.dk.ge (Georgian) */
function kindKa(title, summary, country) {
  const x = `${title} ${summary}`;
  if (/ფრ[აე]ნჩ|franchis/i.test(x) || /გასახსნელად|გახსნ(ა|ას|აზე|ის)(?![ა-ჰ])|ქსელ(ის განვითარებას|ისთვის) .*(პარტნიორ|გთავაზობ)|ჩართო .*ქსელში|პარტნიორს .*დაწყებას სთავაზობს/.test(title)
    || (/^როგორ/.test(title) && /[A-Z][a-z]+ [A-Z][a-z]+/.test(title))) return "franchise";
  if (/AI-პროექტ|AI-დახარისხ|კოორდინატორ|უნივერსიტეტ|ერთობლივ პროექტ|ევროპულ პროექტ|ფასიანი პილოტ|კონსორციუმ/.test(title)) return "research";
  if (/ინვესტორ/.test(title)) return "invest";
  if (/ — .*(მიწოდება|…)$|ეძებენ|სჭირდება|(ბრენდებს|ბრენდების|მწარმოებ[ა-ჰ]*|მომწოდებ[ა-ჰ]*) .*ეძებს|(მწარმოებელს|მომწოდებელს|ბრენდებს) ეძებს|შესაძლოა .*(გაიყიდოს|ბრენდის)/.test(title)) return "buyer";
  if (/დისტრიბუტორ(ს|სა|ებს) |გაყიდვ[ა-ჰ]* [^.]*(პარტნიორ|წარმომადგენ|აგენტ)/.test(title)) return "seller";
  if (/სამონტაჟო|მონიტორინგისთვის/.test(title) && /ეძებს/.test(title)) return "service";
  if (/პარტნიორ[ა-ჰ]* .*(ეძებს|სთავაზობს)|დაამზადებს|სთავაზობს/.test(title)) return "seller";
  /* a foreign company whose article says it is looking for something */
  if (country && country !== "Georgia" && /ეძებ|სჭირდება|ყიდულობს|შეისყიდ|მყიდველ/.test(summary)) return "buyer";
  if (country && country !== "Georgia" && /სთავაზობს|დისტრიბუტორ/.test(summary)) return "seller";
  return "idea";
}

/* Enterprise Europe Network (English) */
function kindEn(ref, title) {
  if (/^(TR|RDR)/.test(ref)) return "research";
  const t = title.toLowerCase();
  if (/franchis/.test(t)) return "franchise";
  if (/horizon|eurostars|\br&d\b|research (partner|cooperation)|consortium|erasmus|\bhosts\b|new entrepreneurs|\bpilots?\b|test their/.test(t)) return "research";
  if (/\binvestor\b|investment (opportunity|potential)/.test(t)) return "invest";
  if (/to represent|authori[sz]ed distributor|act as [^.]*(agent|distributor|partner)|commercial agent .*seeking/.test(t)) return "buyer";
  if (/\boffer(s|ing)\b|develops custom|product owners/.test(t)) return "seller";
  const m = /(seek|look(ing|s)? for|search(es|ing)? for|sought|needs?\b|to identify|to import)(.*)/.exec(t);
  const after = m ? m[4] : "";
  const goods = /supplier|manufactur|producer|supply|brands?\b|products?\b|sourc|waste|material|co-?pack|production partner|bottling|generators?|software|handles|subcontract|raw/;
  if (!goods.test(after) && /distributor|dealer|sales rep/.test(after)) return "seller";
  if (goods.test(after) || /(supplier|manufactur|producer)[^.]*sought|manufacturer .*is sought/.test(t)) return "buyer";
  /* asking for a company to work with rather than for goods */
  const help = /partner|agenc(y|ies)|operators|providers|integrators|consultanc|universit|organi[sz]ation|laborator|coordinator|installation|maintenance|cooperation|collaborat|expertise|companies|management|facility|developers|managers/;
  return !m || help.test(after) ? "service" : "buyer";
}

const EASY = /food|beverage|decor|textile|cloth|wood|pallet|packag|paper|\bbags?\b|furniture|\bhome\b|\btoys?\b|flour|grain|wine|spirits|cosmetic|skincare|jewell|\bpet\b|garden|towel|ceramic|candle|\btea\b|juice|\bnuts?\b|fruit|\boils?\b|mattress|knitwear|კვებ|საკვებ|ხილ|ბოსტნ|ჩაი(?![ა-ჰ])|ჩაის|ჯემ|წვენ|ფქვილ|პირსახოც|მაისურ|ხალიჩ|საბნ|ბალიშ|ავეჯ|(^| )ხის |მუყაო|ყუთ|შეფუთ|სანთ|კერამიკ|ქოთნ|ზეთ|კენკ|ყურძ|ვაშლ|ბროწეულ|ნიგვზ|ქიშმიშ|ჩირ|სოკო|კრემ|შამპუნ|სამკაულ|ტანსაცმ|ტექსტილ|დეკორ|შოკოლად/i;
const HARD = /medical|pharma|biolog|laborator|semiconductor|robot|machin|equipment|laser|batter|electronic|software|drone|radio|\brf\b|engine\b|forklift|generator|membrane|chemical|ammunition|\buav\b|\bai\b|technolog|სამედიცინ|ფილტრ|ელექტრო|პროგრამ|დანადგარ|მოწყობილობ|ქიმი|დრონ/i;
const CERT = /certif|\bmdr\b|organic|haccp|\biso\b|gluten|compliant|სერტიფიკ|ორგანულ/i;
const TRADER = /supplier|distribut|trad|import|wholesal|retail|\bagent|მომწოდებ|მიწოდებ|მყიდველ/i;
const MAKER = /manufactur|producer|production partner|მწარმოებ/i;

const KINDS = {
  buyer: { section: "needs", deal: "Buyer" },
  service: { section: "needs", deal: "Service" },
  seller: { section: "offers", deal: "Sales partner" },
  franchise: { section: "offers", deal: "Franchise" },
  invest: { section: "offers", deal: "Investment" },
  research: { section: "ideas", deal: "Research" },
  idea: { section: "ideas", deal: "Idea" },
};

function analyze({ ref = "", title = "", summary = "", url = "", posted = null, country = "" }, now = new Date()) {
  const ka = /ideas\.dk\.ge/.test(url);
  const kind = ka ? kindKa(title, summary || "", country) : kindEn(ref, title);
  const text = `${title} ${summary || ""}`;
  const p = [];
  if (CLOSED.test(title)) p.push(["The listing is closed", 5]);
  else if (kind === "research") p.push(["Research or technology request: needs a lab or your own product", 7]);
  else if (kind === "idea") p.push(["A business idea: nobody is asking to buy yet", 25]);
  else if (kind === "invest") p.push(["They want your money as an investment", 20]);
  else if (kind === "franchise") {
    p.push(["A franchise: you pay fees and invest to open it", 30]);
    if (/მობილურ|სტუდი|სახლში|დასუფთავ|Coffee-Bike|fit20|Tutor|mobile|home-based/i.test(text)) p.push(["A small format, cheaper to start", 10]);
    else if (/რესტორ|სასტუმრო|ფიტნესკლუბ|პიცერი|კაფე|საცხობ|restaurant|hotel/i.test(text)) p.push(["Needs premises and a large investment", -10]);
  } else {
    if (kind === "buyer") {
      p.push(["A real buyer: someone wants to pay for goods", 40]);
      if (HARD.test(title)) p.push(["Specialised goods: machines or expertise needed", -15]);
      else if (EASY.test(title)) p.push(["Simple goods that can be sourced in Georgia or nearby", 14]);
      if (TRADER.test(title)) p.push(["A trader or middleman can answer", 8]);
      else if (MAKER.test(title)) p.push(["They want the producer, so you need a factory partner", -6]);
    } else if (kind === "service") p.push(["They need a partner to do a service", 40]);
    else {
      p.push(["A producer wants someone to sell its goods", 40]);
      if (HARD.test(title)) p.push(["Specialised goods: machines or expertise needed", -10]);
    }
    if (CERT.test(text)) p.push(["Certificates or standards are mentioned", -6]);
  }
  if (posted && !CLOSED.test(title) && !["research", "idea"].includes(kind)) {
    const d = (now - new Date(posted)) / 864e5;
    const a = d < 30 ? 10 : d < 90 ? 4 : d > 365 ? -25 : d > 240 ? -12 : 0;
    if (a) p.push([a > 0 ? "The listing was recent when checked" : "The listing was old when checked", a]);
  }
  const sum = p.reduce((s, x) => s + x[1], 0), score = Math.max(0, Math.min(80, sum));
  if (score !== sum) p.push(["Score limit", score - sum]);
  return { kind, ...KINDS[kind], score, parts: p };
}
module.exports = { analyze };
