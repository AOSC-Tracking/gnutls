src = [
  'brotlienc.c',
  'oqs.c',
  'tss2_tctildr.c',
  'tss2_esys.c',
  'zstd.c',
  'zlib.c',
  'tss2_mu.c',
  'brotlidec.c',
]

dlwrap = library('dlwrap', src, include_directories: incdirs)
dlwrap_dep = declare_dependency(include_directories: incdirs,
  link_with: dlwrap)
