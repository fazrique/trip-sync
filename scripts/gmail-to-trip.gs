// Gmail → Trip: finds booking confirmations in YOUR Gmail and sends them to your trip's inbox.
// Runs inside your own Google account. Nothing is stored anywhere except the matched mails' text on the trip server.
//
// Setup (2 min):
//   1. script.google.com → New project → paste this file → set TRIP_CODE and YOUR_NAME below.
//   2. Run ▶ "scan" once → Google asks permission to read Gmail (it is your own script) → Allow.
//   3. Triggers (clock icon) → Add trigger → scan · Time-driven · Hour timer · Every hour → Save.
//   Done. Bookings show up under "📥 Found in email" in the trip's Bookings card. You tap Add or Ignore.
//
// To stop: delete the trigger (or the project).

const TRIP_CODE = "PASTE-TRIP-CODE";          // the code after # in your trip link
const YOUR_NAME = "Zac";                       // how you appear in the trip
const SERVER = "https://trip-sync-01l7.onrender.com";
const LOOKBACK = "newer_than:3d";              // first run: change to newer_than:60d to catch older mails, then set back

const QUERY = `${LOOKBACK} -in:spam -in:trash (booking OR confirmation OR confirmed OR itinerary OR "e-ticket" OR eticket OR reservation OR voucher OR "check-in") ` +
  `(from:(airasia OR malaysiaairlines OR batikair OR scoot OR jetstar OR ana OR jal OR agoda OR booking.com OR expedia OR trip.com OR airbnb OR klook OR kkday OR traveloka OR hotels.com OR marriott OR hilton OR jrpass OR smart-ex OR eki-net OR getyourguide OR viator OR rentalcars OR grab) ` +
  `OR subject:(booking OR itinerary OR "e-ticket" OR reservation OR confirmation))`;

function scan() {
  const props = PropertiesService.getUserProperties();
  const sent = JSON.parse(props.getProperty("sent") || "[]");
  const threads = GmailApp.search(QUERY, 0, 30);
  const mails = [];
  for (const t of threads) for (const m of t.getMessages()) {
    const id = m.getId(); if (sent.includes(id)) continue;
    let text = m.getPlainBody() || "";
    // PDF tickets: pull the text out of attachments too (Drive OCR is heavier; plain extraction is enough for most e-tickets)
    for (const a of m.getAttachments()) if (a.getContentType() === "application/pdf" && a.getSize() < 2_000_000) {
      try { text += "\n\n[PDF " + a.getName() + "]\n" + pdfText(a); } catch (e) {}
    }
    mails.push({ id, from: m.getFrom(), subject: m.getSubject(), date: m.getDate().toISOString(), text: text.slice(0, 12000) });
    if (mails.length >= 10) break;
  }
  if (!mails.length) return Logger.log("nothing new");
  const r = UrlFetchApp.fetch(`${SERVER}/t/${TRIP_CODE}/inbox`, { method: "post", contentType: "application/json", muteHttpExceptions: true,
    payload: JSON.stringify({ who: YOUR_NAME, mails }) });
  Logger.log(r.getResponseCode() + " " + r.getContentText());
  if (r.getResponseCode() === 200) { for (const m of mails) sent.push(m.id); props.setProperty("sent", JSON.stringify(sent.slice(-400))); }
}

// PDF → text via a temporary Google Doc conversion (deleted right after)
function pdfText(blob) {
  const file = Drive.Files.insert({ title: "tmp-ticket", mimeType: "application/vnd.google-apps.document" }, blob, { ocr: true, ocrLanguage: "en" });
  try { return DocumentApp.openById(file.id).getBody().getText().slice(0, 6000); }
  finally { Drive.Files.remove(file.id); }
}
// If pdfText errors with "Drive is not defined": Services (+) → Drive API → Add. Or just delete the PDF block above — email bodies usually have everything.
