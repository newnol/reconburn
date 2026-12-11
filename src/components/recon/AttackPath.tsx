export function AttackPath({ steps }: { steps: string[] }) {
  if (!steps || steps.length === 0) return null;
  return (
    <div className="rb-path">
      {steps.map((step, i) => (
        <div className="rb-path__step-wrap" key={`${step}-${i}`}>
          <div className="rb-path__step">
            <span className="rb-path__num">{String(i + 1).padStart(2, "0")}</span>
            <span>{step}</span>
          </div>
          {i < steps.length - 1 ? <div className="rb-path__arrow" aria-hidden /> : null}
        </div>
      ))}
    </div>
  );
}
