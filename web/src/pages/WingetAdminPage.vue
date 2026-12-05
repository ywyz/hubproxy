<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { onBeforeRouteLeave } from 'vue-router'
import { ListChecks, Loader2, LogIn, Package, Search, ShieldCheck, X } from 'lucide-vue-next'
import { ApiError } from '@/api'
import Button from '@/components/ui/Button.vue'
import Input from '@/components/ui/Input.vue'
import WingetInstallerList from '@/components/WingetInstallerList.vue'
import { errorMessage } from '@/lib/utils'
import {
  getPackage, getSelections, revokePackage, savePackage, searchPackages,
  type PackageDetails, type PackageRef, type SavedVersion,
} from '@/wingetAdmin'

const access = ref<'checking' | 'ready' | 'login' | 'denied' | 'disabled' | 'error'>('checking')
const query = ref('')
const searched = ref('')
const searching = ref(false)
const results = ref<PackageRef[]>([])
const searchError = ref('')
const saved = ref<SavedVersion[]>([])
const savedError = ref('')
const pkg = ref<PackageDetails | null>(null)
const target = ref({ id: '', version: '' })
const packageError = ref('')
const loading = ref(false)
const selected = ref<string[]>([])
const writing = ref(false)
const conflict = ref(false)
const notice = ref('')
const dirty = computed(() => {
  const original = new Set(pkg.value?.installers.filter(item => item.selected).map(item => item.key))
  return selected.value.length !== original.size || selected.value.some(key => !original.has(key))
})

const activeReads = new Map<string, AbortController>()
let mounted = true

function startRead(kind: string) {
  activeReads.get(kind)?.abort()
  const controller = new AbortController()
  activeReads.set(kind, controller)
  return controller.signal
}

function stopReads() {
  for (const controller of activeReads.values()) controller.abort()
}

function accountError(error: unknown) {
  if (!(error instanceof ApiError) || ![401, 403].includes(error.status)) return false
  stopReads()
  pkg.value = null
  selected.value = []
  saved.value = []
  results.value = []
  access.value = error.status === 401 ? 'login' : 'denied'
  if (access.value === 'login') window.location.replace('/login')
  return true
}

async function refreshSaved() {
  const signal = startRead('saved')
  savedError.value = ''
  try {
    const data = await getSelections(signal)
    if (signal.aborted) return
    saved.value = data.packages || []
    access.value = 'ready'
  } catch (error) {
    if (signal.aborted || accountError(error)) return
    if (error instanceof ApiError && error.status === 404) {
      access.value = 'disabled'
      return
    }
    savedError.value = errorMessage(error, '无法读取已保存的选择。')
    if (access.value !== 'ready') access.value = 'error'
  }
}

async function search() {
  const term = query.value.trim()
  if (!term) return
  const signal = startRead('search')
  results.value = []
  searchError.value = ''
  searched.value = term
  searching.value = true
  try {
    const data = await searchPackages(term, signal)
    if (!signal.aborted) results.value = data.packages || []
  } catch (error) {
    if (!signal.aborted && !accountError(error)) searchError.value = errorMessage(error, '搜索失败。')
  } finally {
    if (!signal.aborted) searching.value = false
  }
}

function applyPackage(data: PackageDetails) {
  pkg.value = data
  selected.value = [...new Set(data.installers.filter(row => row.selected).map(row => row.key))]
  target.value = { id: data.id, version: data.version }
  conflict.value = false
}

async function loadPackage(id: string, version = '') {
  const signal = startRead('package')
  target.value = { id, version }
  pkg.value = null
  selected.value = []
  loading.value = true
  packageError.value = ''
  conflict.value = false
  try {
    const data = await getPackage(id, version, signal)
    if (!signal.aborted) applyPackage(data)
  } catch (error) {
    if (!signal.aborted && !accountError(error)) packageError.value = errorMessage(error, '无法读取安装文件。')
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

function canDiscard() {
  return !dirty.value || window.confirm('当前选择尚未保存，要放弃这些更改吗？')
}

function openPackage(id: string, version = '', select?: HTMLSelectElement) {
  if (writing.value || !canDiscard()) {
    if (select && pkg.value) select.value = pkg.value.version
    return
  }
  notice.value = ''
  void loadPackage(id, version)
}

function changeVersion(event: Event) {
  const select = event.target as HTMLSelectElement
  if (pkg.value) openPackage(pkg.value.id, select.value, select)
}

function toggle(key: string, checked: boolean) {
  selected.value = checked ? [...new Set([...selected.value, key])] : selected.value.filter(item => item !== key)
  notice.value = ''
}

function isConflict(error: unknown) {
  return error instanceof ApiError && [409, 412].includes(error.status)
}

async function save() {
  if (!pkg.value || !dirty.value || writing.value || conflict.value) return
  writing.value = true
  packageError.value = ''
  notice.value = ''
  const { id, version } = pkg.value
  try {
    const updated = await savePackage(pkg.value, selected.value)
    if (!mounted) return
    applyPackage(updated)
    notice.value = `已保存 ${id} ${version} 的安装文件选择。`
    await Promise.all([refreshSaved(), loadPackage(id, version)])
  } catch (error) {
    if (!mounted || accountError(error)) return
    conflict.value = isConflict(error)
    packageError.value = conflict.value
      ? '目录或保存记录已更新。请重新读取当前版本，再选择需要授权的文件。'
      : errorMessage(error, '保存失败。')
  } finally {
    writing.value = false
  }
}

async function revoke(item: SavedVersion) {
  if (writing.value) return
  const current = target.value
  const editing = current.id === item.id && (!current.version || current.version === item.version)
  const warning = editing && dirty.value ? '当前未保存的更改也会被清除。' : ''
  if (!window.confirm(`撤销 ${item.id} ${item.version} 的全部手动选择？${warning}`)) return
  writing.value = true
  notice.value = ''
  savedError.value = ''
  try {
    await revokePackage(item)
    if (!mounted) return
    notice.value = `已撤销 ${item.id} ${item.version} 的手动选择。`
    await Promise.all([refreshSaved(), editing ? loadPackage(current.id, current.version) : undefined])
  } catch (error) {
    if (!mounted || accountError(error)) return
    if (isConflict(error)) {
      if (editing) conflict.value = true
      await refreshSaved()
      if (access.value === 'ready') {
        savedError.value ||= '记录已更新，本次撤销未执行。请核对最新选择后再操作。'
      }
    } else {
      savedError.value = errorMessage(error, '撤销失败。')
    }
  } finally {
    writing.value = false
  }
}

function beforeUnload(event: BeforeUnloadEvent) {
  if (access.value === 'ready' && (dirty.value || writing.value)) {
    event.preventDefault()
    event.returnValue = ''
  }
}

onBeforeRouteLeave(() => !writing.value && canDiscard())
onMounted(() => {
  window.addEventListener('beforeunload', beforeUnload)
  void refreshSaved()
})
onBeforeUnmount(() => {
  mounted = false
  stopReads()
  window.removeEventListener('beforeunload', beforeUnload)
})
</script>

<template>
  <div class="space-y-7">
    <header class="space-y-2">
      <h1 class="font-display text-3xl font-semibold tracking-tight sm:text-4xl">WinGet 安装器管理</h1>
      <p class="max-w-3xl text-muted-foreground">按实际下载地址和 SHA256 选择加速文件。新版本使用不同安装文件时，需要重新选择。</p>
    </header>

    <div v-if="access !== 'ready'" class="surface-panel space-y-3" aria-live="polite">
      <p v-if="access === 'checking'" class="flex items-center gap-2"><Loader2 class="size-4 animate-spin" /> 正在检查管理权限…</p>
      <template v-else-if="access === 'login' || access === 'denied'">
        <h2 class="font-semibold">{{ access === 'denied' ? '当前账户没有 WinGet 管理权限' : '请先登录管理员账户' }}</h2>
        <p class="text-sm text-muted-foreground">{{ access === 'denied' ? '要管理安装器，请在账户页退出当前账户，再使用管理员账户登录。' : '管理安装器需要管理员账户。' }}</p>
        <a href="/login" class="inline-flex items-center gap-1.5 text-primary underline underline-offset-4"><LogIn class="size-4" /> {{ access === 'denied' ? '切换账户' : '前往登录' }}</a>
      </template>
      <p v-else-if="access === 'disabled'">此实例未启用 WinGet 安装器管理。</p>
      <template v-else>
        <p class="text-destructive">{{ savedError }}</p>
        <Button variant="outline" size="sm" @click="refreshSaved">重新读取</Button>
      </template>
    </div>

    <div v-else class="grid items-start gap-6 lg:grid-cols-[minmax(16rem,0.8fr)_minmax(0,1.8fr)]">
      <aside class="min-w-0 space-y-5">
        <section class="surface-panel space-y-3">
          <h2 class="flex items-center gap-2 font-semibold"><Search class="size-4 text-primary" /> 查询软件</h2>
          <form class="flex items-center gap-2" @submit.prevent="search">
            <Input v-model="query" type="search" aria-label="软件名称或包 ID" placeholder="软件名称或包 ID" class="min-w-0 flex-1" />
            <Button type="submit" :disabled="!query.trim()">搜索</Button>
          </form>
          <p v-if="searching" role="status" class="text-sm text-muted-foreground">正在查询…</p>
          <p v-else-if="searchError" role="alert" class="break-words text-sm text-destructive">{{ searchError }}</p>
          <p v-else-if="searched && !results.length" role="status" class="text-sm text-muted-foreground">没有找到“{{ searched }}”。</p>
          <ul v-if="results.length" aria-label="搜索结果" class="max-h-80 divide-y divide-border/70 overflow-y-auto">
            <li v-for="item in results" :key="item.id">
              <button type="button" :disabled="writing" class="w-full rounded px-2 py-2 text-left hover:bg-accent" :class="target.id === item.id && 'bg-accent'" @click="openPackage(item.id)">
                <span class="block break-words font-medium">{{ item.name }}</span>
                <span class="block break-all font-mono text-xs text-muted-foreground">{{ item.id }}</span>
              </button>
            </li>
          </ul>
        </section>

        <section class="surface-panel space-y-3">
          <h2 class="flex items-center gap-2 font-semibold"><ListChecks class="size-4 text-primary" /> 已保存的选择</h2>
          <div v-if="savedError" class="space-y-2">
            <p role="alert" class="break-words text-sm text-destructive">{{ savedError }}</p>
            <Button size="sm" variant="outline" :disabled="writing" @click="refreshSaved">刷新列表</Button>
          </div>
          <p v-else-if="!saved.length" class="text-sm text-muted-foreground">尚未手动选择安装文件。</p>
          <ul v-if="saved.length" class="max-h-[28rem] divide-y divide-border/70 overflow-y-auto" aria-label="已保存的软件版本">
            <li v-for="item in saved" :key="`${item.id}/${item.version}`" class="flex items-center gap-1 py-2">
              <button type="button" :disabled="writing" class="min-w-0 flex-1 rounded px-1 text-left hover:bg-accent" @click="openPackage(item.id, item.version)">
                <span class="block break-words font-medium">{{ item.name || item.id }}</span>
                <span v-if="item.name" class="block break-all font-mono text-xs text-muted-foreground">{{ item.id }}</span>
                <span class="block break-all text-sm text-muted-foreground">{{ item.version }} · {{ item.count }} 个文件</span>
              </button>
              <Button size="sm" variant="ghost" :disabled="writing" :aria-label="`撤销 ${item.id} ${item.version}`" @click="revoke(item)"><X class="size-3.5" />撤销</Button>
            </li>
          </ul>
        </section>
      </aside>

      <section class="surface-panel min-w-0 space-y-4" aria-label="安装文件">
        <p v-if="notice" role="status" class="break-words text-sm font-medium text-primary">{{ notice }}</p>
        <p v-if="loading" role="status" class="flex items-center gap-2 text-muted-foreground"><Loader2 class="size-4 animate-spin" /> 正在读取安装文件…</p>
        <div v-if="packageError" class="space-y-2">
          <p role="alert" class="break-words text-sm text-destructive">{{ packageError }}</p>
          <Button v-if="!pkg || conflict" variant="outline" size="sm" :disabled="writing" @click="openPackage(target.id, target.version)">重新读取当前版本</Button>
        </div>
        <template v-if="pkg">
          <header class="flex flex-wrap items-start justify-between gap-3">
            <div class="min-w-0">
              <h2 class="break-words text-xl font-semibold">{{ pkg.name }}</h2>
              <p class="break-all font-mono text-sm text-muted-foreground">{{ pkg.id }}</p>
            </div>
            <label class="flex flex-wrap items-center gap-2 text-sm">版本
              <select :value="pkg.version" :disabled="writing" class="max-w-full rounded-lg border border-input bg-background px-2 py-1.5" @change="changeVersion">
                <option v-for="version in pkg.versions" :key="version" :value="version">{{ version }}</option>
              </select>
            </label>
          </header>
          <p class="text-sm text-muted-foreground">每项对应一个文件。共用同一文件的架构、语言和安装范围会一起生效。</p>
          <WingetInstallerList :installers="pkg.installers" :keys="selected" :disabled="writing || conflict" @toggle="toggle" />
          <p v-if="!pkg.installers.length" class="text-muted-foreground">此版本没有安装文件。</p>
          <div class="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
            <p class="text-sm text-muted-foreground" aria-live="polite">已选 {{ selected.length }} 个文件<span v-if="dirty"> · 有未保存的更改</span></p>
            <div class="flex flex-wrap gap-2">
              <Button v-if="conflict && !packageError" size="sm" variant="outline" :disabled="writing" @click="openPackage(pkg.id, pkg.version)">重新读取当前版本</Button>
              <Button v-if="dirty && !conflict" size="sm" variant="ghost" :disabled="writing" @click="applyPackage(pkg)">放弃更改</Button>
              <Button size="sm" :disabled="!dirty || writing || conflict" @click="save">保存选择</Button>
            </div>
          </div>
        </template>
        <div v-else-if="!loading && !packageError" class="py-6 text-center text-muted-foreground">
          <Package class="mx-auto mb-3 size-7" />
          <p>选择搜索结果或已保存的版本，查看实际安装文件。</p>
        </div>
      </section>
    </div>

    <p v-if="access === 'ready' || access === 'denied'" class="flex flex-wrap items-center gap-x-2 text-sm text-muted-foreground">
      <a href="/login" class="inline-flex items-center gap-1 text-primary underline underline-offset-4"><ShieldCheck class="size-4" /> 账户与退出</a>
      <span>在同一浏览器打开本站允许的 HubProxy 下载链接，即可下载超过 2 GiB（默认匿名门槛）的文件。</span>
    </p>
    <p v-else-if="access === 'login'" class="flex flex-wrap items-center gap-x-2 text-sm text-muted-foreground">
      <a href="/login" class="inline-flex items-center gap-1 text-primary underline underline-offset-4"><LogIn class="size-4" /> 大文件下载登录</a>
      <span>登录后可在同一浏览器下载超过本站匿名门槛的文件。</span>
    </p>
  </div>
</template>
