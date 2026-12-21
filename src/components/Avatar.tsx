interface AvatarProps {
  username: string;
  size?: 'sm' | 'md' | 'lg';
  online?: boolean;
}

const PALETTES = [
  'bg-[#E6EFEA] text-[#0F4C3A]',
  'bg-[#E8ECEF] text-[#28404F]',
  'bg-[#ECEAE4] text-[#4C4332]',
  'bg-[#E9E8F0] text-[#3B3759]',
  'bg-[#EFE9E6] text-[#593E33]',
  'bg-[#E5ECEE] text-[#1E4B52]',
];

function pickPalette(username: string): string {
  let hash = 0;
  for (let i = 0; i < username.length; i++) {
    hash = (hash * 31 + username.charCodeAt(i)) >>> 0;
  }
  return PALETTES[hash % PALETTES.length];
}

export function Avatar({ username, size = 'md', online }: AvatarProps) {
  const clean = username.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
  const initials = clean.slice(0, 2) || '??';
  const palette = pickPalette(username.toLowerCase());

  const sizeClass =
    size === 'sm'
      ? 'h-8 w-8 text-xs'
      : size === 'lg'
        ? 'h-12 w-12 text-base'
        : 'h-10 w-10 text-sm';

  return (
    <div className={`relative shrink-0 ${sizeClass}`}>
      <div
        className={`flex h-full w-full items-center justify-center rounded-full font-semibold tracking-tight ${palette}`}
        aria-hidden="true"
      >
        {initials}
      </div>
      {online && (
        <span
          className="absolute right-0 bottom-0 h-2.5 w-2.5 rounded-full border-2 border-white bg-[#16A34A]"
          title="Online"
          aria-label="Online"
        />
      )}
    </div>
  );
}
