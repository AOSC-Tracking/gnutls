src = [
  '../../../gnulib/lib/uniwidth/u32-width.c',
  '../../../gnulib/lib/uniwidth/u16-width.c',
  '../../../gnulib/lib/uniwidth/u32-strwidth.c',
  '../../../gnulib/lib/uniwidth/u16-strwidth.c',
  '../../../gnulib/lib/uniwidth/u8-strwidth.c',
  '../../../gnulib/lib/uniwidth/u8-width.c',
  '../../../gnulib/lib/uniwidth/width.c',
]

uniwidth = library('uniwidth', src, include_directories : incdirs)
uniwidth_dep = declare_dependency(include_directories : incdirs,
  link_with : uniwidth)
