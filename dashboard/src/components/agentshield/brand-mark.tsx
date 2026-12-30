export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <path
        d="M16 2 28 6.5V15c0 7.4-4.9 12.6-12 15C8.900 27.600 4 22.400 4 15V6.500Z"
        className="fill-primary/15 stroke-primary"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path d="M18.5 7.5 10.500 17.500h5L13.5 25l8-10.500h-5Z" className="fill-primary" />
    </svg>
  );
}
