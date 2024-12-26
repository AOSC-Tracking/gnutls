src = [
  '../../../gnulib/lib/unilbrk/ulc-common.c',
  '../../../gnulib/lib/unilbrk/ulc-width-linebreaks.c',
  '../../../gnulib/lib/unilbrk/ulc-possible-linebreaks.c',
  '../../../gnulib/lib/unilbrk/u32-possible-linebreaks.c',
  '../../../gnulib/lib/unilbrk/lbrktables.c',
  '../../../gnulib/lib/unilbrk/u16-width-linebreaks.c',
  '../../../gnulib/lib/unilbrk/u16-possible-linebreaks.c',
  '../../../gnulib/lib/unilbrk/u8-possible-linebreaks.c',
  '../../../gnulib/lib/unilbrk/u32-width-linebreaks.c',
  '../../../gnulib/lib/unilbrk/u8-width-linebreaks.c',
]

unilbrk = library('unilbrk', src, include_directories : incdirs)
unilbrk_dep = declare_dependency(include_directories : incdirs,
  link_with : unilbrk)
