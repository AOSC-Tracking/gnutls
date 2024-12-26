src = [
  '../../../gnulib/lib/uniwbrk/wordbreak-property.c',
  '../../../gnulib/lib/uniwbrk/u16-wordbreaks.c',
  '../../../gnulib/lib/uniwbrk/u8-wordbreaks.c',
  '../../../gnulib/lib/uniwbrk/ulc-wordbreaks.c',
  '../../../gnulib/lib/uniwbrk/u32-wordbreaks.c',
  '../../../gnulib/lib/uniwbrk/wbrktable.c',
]

uniwbrk = library('uniwbrk', src, include_directories : incdirs)
uniwbrk_dep = declare_dependency(include_directories : incdirs,
  link_with : uniwbrk)
