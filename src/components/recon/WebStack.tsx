export function WebStack({ items }: { items: string[] }) {
  if (!items || items.length === 0) return <div className="rb-empty">No stack fingerprints detected.</div>;
  return (
    <div className="rb-stack-badges">
      {items.map((item, i) => (
        <span key={`${item}-${i}`} className="rb-badge">
          {item}
        </span>
      ))}
    </div>
  );
}
