<script lang="ts">
  let { size = 34 }: { size?: number } = $props()
</script>

<svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="#2f6fde" />
  <circle cx="25" cy="25" r="11" fill="none" stroke="#fff" stroke-width="4" />
  <path d="M33 33 L49 49 M42 42 L47 37 M46 46 L51 41" stroke="#fff" stroke-width="4" stroke-linecap="round" fill="none" />
</svg>
