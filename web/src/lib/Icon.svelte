<script lang="ts">
  import { iconPaths, type IconName } from './icons';

  let { name, size = 18 }: { name: IconName; size?: number } = $props();

  const paths = $derived(iconPaths(name));
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="1.8"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  focusable="false"
>
  {#each paths as d (d)}
    <path {d} />
  {/each}
</svg>
