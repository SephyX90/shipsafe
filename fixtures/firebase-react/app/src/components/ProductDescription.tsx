import DOMPurify from "dompurify";

export default function ProductDescription({ html }: { html: string }) {
  const clean = DOMPurify.sanitize(html, { USE_PROFILES: { html: true } });

  return <div className="product-description" dangerouslySetInnerHTML={{ __html: clean }} />;
}
