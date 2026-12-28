<template>
  <div class="af-2fa-hint flex items-center gap-3.5 rounded-lg border border-border bg-surface-hover px-4 py-3.5">
    <span class="af-2fa-hint-icon flex w-11 h-11 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary dark:bg-primary/20">
      <slot name="icon" />
    </span>
    <p class="af-2fa-hint-text text-sm leading-5 text-text-muted">
      <slot />
    </p>
  </div>
</template>
