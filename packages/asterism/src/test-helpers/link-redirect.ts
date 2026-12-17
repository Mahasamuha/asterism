/** The URL a link-redirect page (beginLink's 200 response) sends the browser to,
 * read from its meta refresh. Throws if the page has none. */
export function metaRefreshUrl(html: string): string {
  const match = /<meta http-equiv="refresh" content="0;url=([^"]*)">/.exec(html);
  if (!match) throw new Error("no meta refresh in page");
  return match[1]!.replaceAll("&amp;", "&").replaceAll("&#34;", '"').replaceAll("&#39;", "'").replaceAll("&lt;", "<").replaceAll("&gt;", ">");
}
