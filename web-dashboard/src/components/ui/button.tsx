import { cva, type VariantProps } from 'class-variance-authority';
import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { cn } from '../../lib/utils';

export const buttonVariants = cva(
  'inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 disabled:pointer-events-none disabled:opacity-45 [&>svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'bg-sky-500 text-slate-950 hover:bg-sky-400',
        secondary:
          'border border-slate-300 bg-white text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800',
        danger:
          'border border-rose-500/40 bg-rose-500/15 text-rose-700 hover:bg-rose-500/25 dark:text-rose-200',
        ghost:
          'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-slate-100',
      },
      size: {
        sm: 'h-7 px-2.5 text-[11px]',
        md: 'h-9 px-3.5 text-xs',
        lg: 'h-10 px-4 text-sm',
      },
      iconOnMobile: {
        true: '',
        false: '',
      },
    },
    compoundVariants: [
      { size: 'sm', iconOnMobile: true, class: 'w-7 px-0 md:w-auto md:px-2.5' },
      { size: 'md', iconOnMobile: true, class: 'w-9 px-0 md:w-auto md:px-3.5' },
      { size: 'lg', iconOnMobile: true, class: 'w-10 px-0 md:w-auto md:px-4' },
    ],
    defaultVariants: {
      variant: 'default',
      size: 'md',
      iconOnMobile: false,
    },
  },
);

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export function Button({ className, variant, size, iconOnMobile, ...props }: ButtonProps) {
  return (
    <button
      className={cn(buttonVariants({ variant, size, iconOnMobile }), className)}
      {...props}
    />
  );
}

export function ButtonLabel({ children }: { children: ReactNode }) {
  return <span className="hidden md:inline">{children}</span>;
}
