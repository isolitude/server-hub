import { describe, expect, it } from 'vitest';
import { cn } from '../../lib/utils';
import { buttonVariants } from './button';

describe('buttonVariants', () => {
  it('always includes shrink-0 and whitespace-nowrap', () => {
    const classes = cn(buttonVariants()).split(/\s+/);
    expect(classes).toContain('shrink-0');
    expect(classes).toContain('whitespace-nowrap');
  });

  it('applies mobile square icon classes for default md size when iconOnMobile is true', () => {
    const classes = cn(buttonVariants({ iconOnMobile: true })).split(/\s+/);
    expect(classes).toContain('w-9');
    expect(classes).toContain('px-0');
    expect(classes).toContain('md:w-auto');
    expect(classes).toContain('md:px-3.5');
    expect(classes).not.toContain('px-3.5');
  });

  it('applies mobile square icon classes for sm size when iconOnMobile is true', () => {
    const classes = cn(buttonVariants({ size: 'sm', iconOnMobile: true })).split(/\s+/);
    expect(classes).toContain('w-7');
    expect(classes).toContain('px-0');
    expect(classes).toContain('md:w-auto');
    expect(classes).toContain('md:px-2.5');
    expect(classes).not.toContain('px-2.5');
  });

  it('keeps default padding for sm size when iconOnMobile is omitted', () => {
    const classes = cn(buttonVariants({ size: 'sm' })).split(/\s+/);
    expect(classes).toContain('px-2.5');
    expect(classes).not.toContain('w-7');
    expect(classes).not.toContain('px-0');
  });
});
