import Link from "next/link";

export default function HomePage() {
  return (
    <section className="hero">
      <h1>Write it down. Find it later.</h1>
      <p className="muted">
        Inkwell keeps your notes, long-form documents and projects in one quiet place.
      </p>
      <Link href="/login" className="button">
        Get started free
      </Link>
    </section>
  );
}
