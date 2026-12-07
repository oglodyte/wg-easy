<template>
  <fieldset class="col-span-full space-y-3">
    <legend class="font-medium">{{ $t('admin.regional.countries') }}</legend>
    <p class="text-sm">{{ $t('admin.regional.help') }}</p>
    <label class="block text-sm" for="country-search">{{
      $t('admin.regional.search')
    }}</label>
    <ComboboxRoot
      v-model="selected"
      multiple
      ignore-filter
      open-on-click
      class="relative"
    >
      <ComboboxAnchor
        class="flex items-center rounded border bg-white dark:bg-neutral-800"
      >
        <ComboboxInput
          id="country-search"
          v-model="query"
          :placeholder="$t('admin.regional.search')"
          class="min-w-0 flex-1 bg-transparent p-2"
        />
        <ComboboxTrigger
          type="button"
          :aria-label="$t('admin.regional.countries')"
          class="px-3"
        >
          <ChevronDownIcon class="size-5" aria-hidden="true" />
        </ComboboxTrigger>
      </ComboboxAnchor>
      <ComboboxContent
        class="absolute z-20 mt-1 max-h-60 w-full overflow-y-auto rounded border bg-white p-1 shadow dark:bg-neutral-800"
      >
        <ComboboxItem
          v-for="code in matches"
          :key="code"
          :value="code"
          class="flex cursor-pointer items-center justify-between rounded px-2 py-1 data-[highlighted]:bg-gray-100 dark:data-[highlighted]:bg-neutral-700"
        >
          {{ name(code) }} ({{ code }})
          <ComboboxItemIndicator
            ><CheckIcon class="size-4" aria-hidden="true"
          /></ComboboxItemIndicator>
        </ComboboxItem>
        <p v-if="!matches.length" role="status" class="p-2">
          {{ $t('admin.regional.noMatches') }}
        </p>
      </ComboboxContent>
    </ComboboxRoot>
    <ul v-if="selected.length" class="flex flex-wrap gap-2">
      <li v-for="code in selected" :key="code">
        <button
          type="button"
          class="inline-flex items-center gap-1 rounded border px-2 py-1 text-sm"
          :aria-label="
            $t('admin.regional.removeCountry', { country: name(code) })
          "
          @click="selected = selected.filter((c) => c !== code)"
        >
          {{ name(code) }} ({{ code }})
          <XMarkIcon aria-hidden="true" class="size-4" />
        </button>
      </li>
    </ul>
    <div v-if="selected.length && hasDefault" class="space-y-2 text-sm">
      <p>{{ $t('admin.regional.defaultCoverage') }}</p>
      <BaseSecondaryButton type="button" @click="$emit('removeDefault')">{{
        $t('admin.regional.removeDefault')
      }}</BaseSecondaryButton>
    </div>
    <template v-if="selected.length">
      <p class="text-sm">
        <a
          href="https://www.ipdeny.com/ipblocks/"
          target="_blank"
          rel="noreferrer"
          class="underline"
          >IPdeny</a
        >
        ·
        <a
          href="https://www.ipdeny.com/copyright.php"
          target="_blank"
          rel="noreferrer"
          class="underline"
          >{{ $t('admin.regional.attribution') }}</a
        >
      </p>
      <p v-if="loadError" role="alert">
        {{ $t('admin.regional.statusUnavailable') }}
      </p>
      <p
        v-if="
          data &&
          selected.some((code) => !data?.some((feed) => feed.country === code))
        "
        class="text-sm"
      >
        {{ $t('admin.regional.bootstrap') }}
      </p>
      <section
        v-for="feed in visibleFeeds"
        :key="feed.country"
        class="space-y-2 rounded border p-3 text-sm dark:border-neutral-600"
      >
        <h4 class="font-medium">
          {{ name(feed.country) }} ({{ feed.country }})
        </h4>
        <p v-if="!feed.desiredDigest">{{ $t('admin.regional.bootstrap') }}</p>
        <p v-if="feed.lastCheckedAt">
          {{ $t('admin.regional.checked', { time: date(feed.lastCheckedAt) }) }}
        </p>
        <p v-if="feed.lastVerifiedDigest" :title="feed.lastVerifiedDigest">
          {{
            $t('admin.regional.active', {
              version: short(feed.lastVerifiedDigest),
              age: age(feed.activeSnapshotCreatedAt),
            })
          }}
        </p>
        <p v-else>{{ $t('admin.regional.noActive') }}</p>
        <p
          v-if="
            feed.desiredDigest && feed.desiredDigest !== feed.lastVerifiedDigest
          "
          :title="feed.desiredDigest"
        >
          {{
            $t('admin.regional.desired', { version: short(feed.desiredDigest) })
          }}
        </p>
        <p v-if="feed.pendingAppliedDigest">
          {{
            $t('admin.regional.applying', {
              version: short(feed.pendingAppliedDigest),
            })
          }}
        </p>
        <p v-if="feed.stale && feed.desiredDigest">
          {{ $t('admin.regional.stale') }}
        </p>
        <p v-if="feed.paused">{{ $t('admin.regional.paused') }}</p>
        <p v-if="feed.rejection">
          {{
            $t('admin.regional.rejection', {
              time: date(feed.rejection.at),
              code: feed.rejection.code,
              version: short(feed.rejection.digest),
            })
          }}
        </p>
        <p v-if="feed.retryAfter > now">
          {{ $t('admin.regional.retry', { time: date(feed.retryAfter) }) }}
        </p>
        <p v-if="feed.candidateDigest" :title="feed.candidateDigest">
          {{
            $t('admin.regional.pending', {
              version: short(feed.candidateDigest),
            })
          }}
        </p>
        <p v-if="feed.change">{{ $t('admin.regional.change', feed.change) }}</p>
        <p v-if="feed.previousDigest">
          {{
            $t('admin.regional.previous', {
              version: short(feed.previousDigest),
            })
          }}
        </p>
        <div v-if="feed.groupIds.length" class="flex flex-wrap gap-2">
          <BaseSecondaryButton
            type="button"
            :disabled="busy"
            @click="act(feed.country, 'refresh')"
            >{{ $t('admin.regional.refresh') }}</BaseSecondaryButton
          >
          <BaseSecondaryButton
            type="button"
            :disabled="busy"
            @click="act(feed.country, feed.paused ? 'resume' : 'pause')"
            >{{
              $t(feed.paused ? 'admin.regional.resume' : 'admin.regional.pause')
            }}</BaseSecondaryButton
          >
          <BaseSecondaryButton
            v-if="feed.candidateDigest"
            type="button"
            :disabled="busy"
            @click="act(feed.country, 'review', feed.candidateDigest)"
            >{{ $t('admin.regional.review') }}</BaseSecondaryButton
          >
          <BaseSecondaryButton
            v-if="feed.previousDigest"
            type="button"
            :disabled="busy"
            @click="act(feed.country, 'rollback', feed.previousDigest)"
            >{{ $t('admin.regional.rollback') }}</BaseSecondaryButton
          >
        </div>
        <div
          v-if="
            review?.country === feed.country &&
            review.candidateDigest === feed.candidateDigest &&
            review.currentDigest === feed.desiredDigest
          "
          class="space-y-2"
        >
          <p v-if="review.impact">
            {{ $t('admin.regional.impact', review.impact) }}
          </p>
          <ul
            v-if="review.impact?.examples.length"
            class="list-inside list-disc"
          >
            <li
              v-for="example in review.impact.examples"
              :key="example.memberClientId + '-' + example.destinationIpv4"
            >
              {{
                $t('admin.regional.example', {
                  member: example.memberClientId,
                  address: example.destinationIpv4,
                  before: example.previousGroupId ?? '—',
                  after: example.candidateGroupId ?? '—',
                  oldPrefix: example.previousPrefix ?? '—',
                  newPrefix: example.candidatePrefix ?? '—',
                })
              }}
            </li>
          </ul>
          <BaseSecondaryButton
            type="button"
            :disabled="busy"
            @click="act(feed.country, 'approve', review.candidateDigest)"
            >{{ $t('admin.regional.approve') }}</BaseSecondaryButton
          >
        </div>
      </section>
      <p v-if="message" role="status">{{ message }}</p>
    </template>
  </fieldset>
</template>

<script setup lang="ts">
import {
  CheckIcon,
  ChevronDownIcon,
  XMarkIcon,
} from '@heroicons/vue/24/outline';
import type { TypedInternalResponse } from 'nitropack/types';

import {
  regionalCountries,
  type RegionalCountry,
} from '#shared/utils/regionalCountries';
import { mutationErrorData } from '~/utils/routingEditor';

defineProps<{ hasDefault: boolean }>();
const emit = defineEmits<{ removeDefault: []; changed: [] }>();
const selected = defineModel<RegionalCountry[]>({ required: true });
const { t, locale } = useI18n();
const query = ref('');
const names = computed(
  () => new Intl.DisplayNames([locale.value], { type: 'region' })
);
function name(code: RegionalCountry) {
  return names.value.of(code) ?? code;
}
function searchKey(value: string) {
  return value
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLocaleLowerCase(locale.value)
    .trim();
}
const options = computed(() =>
  regionalCountries
    .map((code) => ({
      code,
      label: name(code),
      key: searchKey(name(code) + ' ' + code),
    }))
    .sort((a, b) => a.label.localeCompare(b.label, locale.value))
);
const matches = computed(() => {
  const term = searchKey(query.value);
  return options.value
    .filter((item) => item.key.includes(term))
    .map((item) => item.code);
});
const {
  data,
  error: loadError,
  refresh,
} = await useFetch('/api/admin/regional-routing');
const visibleFeeds = computed(() =>
  (data.value ?? []).filter((row) => selected.value.includes(row.country))
);
const now = ref(Date.now());
const busy = ref(false);
const message = ref('');
const { resume } = useTimeoutPoll(
  async () => {
    now.value = Date.now();
    if (selected.value.length && !busy.value) await refresh();
  },
  15000,
  { immediate: false }
);
onMounted(resume);
type Result = TypedInternalResponse<
  '/api/admin/regional-routing',
  unknown,
  'post'
>;
const review = ref<Extract<Result, { candidateDigest: string }> | null>(null);
function short(digest: string | null) {
  return digest?.slice(0, 12) ?? '—';
}
function date(ms: number) {
  return new Date(ms).toLocaleString(locale.value);
}
function age(ms: number | null) {
  if (ms === null) return '—';
  const minutes = Math.max(0, Math.floor((now.value - ms) / 60000));
  const formatter = new Intl.RelativeTimeFormat(locale.value, {
    numeric: 'auto',
  });
  if (minutes < 60) return formatter.format(-minutes, 'minute');
  const hours = Math.floor(minutes / 60);
  return hours < 48
    ? formatter.format(-hours, 'hour')
    : formatter.format(-Math.floor(hours / 24), 'day');
}
async function act(
  country: RegionalCountry,
  action: 'refresh' | 'pause' | 'resume' | 'review' | 'approve' | 'rollback',
  digest?: string
) {
  if (busy.value) return;
  if (
    action === 'rollback' &&
    !window.confirm(
      t('admin.regional.confirmRollback', {
        country,
        version: short(digest ?? null),
      })
    )
  )
    return;
  busy.value = true;
  message.value = '';
  try {
    const result = await $fetch('/api/admin/regional-routing', {
      method: 'post',
      body: { country, action, digest },
    });
    if ('candidateDigest' in result) review.value = result;
    else {
      review.value = null;
      message.value = t('admin.regional.actionResult', {
        country,
        result: t(`admin.regional.results.${result.state}`),
      });
    }
    await refresh();
    emit('changed');
  } catch (error) {
    const info = mutationErrorData(error);
    message.value = t('admin.regional.actionFailed', {
      country,
      code: info.code ?? '—',
    });
  } finally {
    busy.value = false;
  }
}
</script>
