/*
 * /p/<token>  →  صفحة ولي الأمر الخفيفة (parent.html)
 * الرابط قصير ونضيف، والـtoken بيقراه parent.html من المسار.
 * بنجيب النسخة النهائية من /parent (بعد ما Pages يشيل .html) عشان مفيش أي redirect للزائر.
 */
export async function onRequest(context) {
  const url = new URL(context.request.url);
  const target = new URL('/parent' + url.search, url);
  return context.env.ASSETS.fetch(new Request(target.toString(), context.request));
}
