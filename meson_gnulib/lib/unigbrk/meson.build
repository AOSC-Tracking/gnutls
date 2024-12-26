src = [
  '../../../gnulib/lib/unigbrk/u16-grapheme-breaks.c',
  '../../../gnulib/lib/unigbrk/u8-grapheme-prev.c',
  '../../../gnulib/lib/unigbrk/ulc-grapheme-breaks.c',
  '../../../gnulib/lib/unigbrk/uc-grapheme-breaks.c',
  '../../../gnulib/lib/unigbrk/u32-grapheme-prev.c',
  '../../../gnulib/lib/unigbrk/uc-is-grapheme-break.c',
  '../../../gnulib/lib/unigbrk/u32-grapheme-breaks.c',
  '../../../gnulib/lib/unigbrk/u32-grapheme-next.c',
  '../../../gnulib/lib/unigbrk/u8-grapheme-breaks.c',
  '../../../gnulib/lib/unigbrk/u16-grapheme-next.c',
  '../../../gnulib/lib/unigbrk/uc-gbrk-prop.c',
  '../../../gnulib/lib/unigbrk/u8-grapheme-next.c',
  '../../../gnulib/lib/unigbrk/u16-grapheme-prev.c',
]

unigbrk = library('unigbrk', src, include_directories : incdirs)
unigbrk_dep = declare_dependency(include_directories : incdirs,
  link_with : unigbrk)
