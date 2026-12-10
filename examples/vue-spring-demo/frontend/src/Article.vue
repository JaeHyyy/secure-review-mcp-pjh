<template>
  <article v-html="articleBody"></article>
</template>

<script setup>
defineProps({ articleBody: String })
</script>
