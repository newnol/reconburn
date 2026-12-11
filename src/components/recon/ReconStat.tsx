const TONE_CLASS: Record<string, string> = {
  good: "rb-stat--good",
  warn: "rb-stat--warn",
  bad: "rb-stat--bad",
  neutral: "rb-stat--neutral",
};

export function ReconStat({ label, value, tone }: { label: string; value: string; tone: string }) {
  return (
    <div className={`rb-stat ${TONE_CLASS[tone] ?? "rb-stat--neutral"}`}>
      <div className="rb-stat__value">{value}</div>
      <div className="rb-stat__label">{label}</div>
    </div>
  );
}
