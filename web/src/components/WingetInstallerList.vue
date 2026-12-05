<script setup lang="ts">
import { computed } from 'vue'
import type { Installer } from '@/wingetAdmin'

const props = defineProps<{
  installers: Installer[]
  keys: string[]
  disabled: boolean
}>()
const emit = defineEmits<{ toggle: [key: string, value: boolean] }>()

const languages = new Intl.DisplayNames(['zh-CN'], { type: 'language' })
const scopeNames: Record<string, string> = { user: '当前用户', machine: '所有用户' }

function language(locale: string) {
  if (!locale) return '语言未指定'
  try {
    const name = languages.of(locale)
    return name && name !== locale ? `${name} (${locale})` : locale
  } catch {
    return locale
  }
}

function installerName(url: string) {
  try {
    const path = new URL(url).pathname
    return decodeURIComponent(path.split('/').pop() || '') || '安装文件'
  } catch {
    return '安装文件'
  }
}

// The server gives the same key to every row with the same URL and SHA256.
// Keep each architecture, locale, scope and installer type tied to its row.
const groups = computed(() => {
  const groups = new Map<string, { installer: Installer; name: string; variants: Set<string> }>()
  for (const installer of props.installers) {
    let group = groups.get(installer.key)
    if (!group) {
      group = { installer, name: installerName(installer.url), variants: new Set() }
      groups.set(installer.key, group)
    }
    const scope = scopeNames[installer.scope] || installer.scope || '范围未指定'
    group.variants.add([language(installer.locale), installer.architecture || '架构未指定', scope, installer.type].filter(Boolean).join(' · '))
  }
  return [...groups.values()]
})
</script>

<template>
  <fieldset :disabled="disabled" class="space-y-3">
    <legend class="sr-only">选择允许加速的安装文件</legend>
    <label
      v-for="{ installer, name, variants } in groups" :key="installer.key"
      class="flex items-start gap-3 rounded-lg border px-3.5 py-4"
      :class="keys.includes(installer.key) ? 'border-primary/50 bg-primary/5' : 'border-border'"
    >
      <input
        type="checkbox" class="mt-1 size-4 shrink-0 accent-primary"
        :checked="keys.includes(installer.key)"
        :disabled="!installer.eligible && !installer.selected"
        :aria-label="`选择 ${name}`"
        @change="emit('toggle', installer.key, ($event.target as HTMLInputElement).checked)"
      >
      <span class="min-w-0 flex-1 space-y-2.5">
        <span class="block break-all font-semibold">{{ name }}</span>
        <span class="flex flex-wrap gap-1.5">
          <span v-for="variant in variants" :key="variant" class="rounded bg-secondary px-2 py-0.5 text-xs text-secondary-foreground">{{ variant }}</span>
        </span>
        <span class="block break-all font-mono text-xs leading-relaxed">
          <span class="font-sans text-muted-foreground">URL </span>{{ installer.url }}
        </span>
        <span class="block break-all font-mono text-xs leading-relaxed">
          <span class="font-sans text-muted-foreground">SHA256 </span>{{ installer.sha256 || '清单未提供' }}
        </span>
        <span v-if="!installer.eligible" class="block text-sm text-muted-foreground">此文件不符合手动加速条件。</span>
        <span v-else-if="installer.effective && !installer.selected" class="block text-sm text-primary">相同文件已由其他选择授权。</span>
      </span>
    </label>
  </fieldset>
</template>
