import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const inputGroupVariants = cva(
  "flex w-full items-center [&>*:not(:first-child)]:rounded-l-none [&>*:not(:first-child)]:border-l-0 [&>*:not(:last-child)]:rounded-r-none",
  {
    variants: {
      size: {
        sm: "[&_input]:h-6 [&_input]:px-3 [&_input]:text-xs [&>div]:h-6 [&>div]:px-3 [&>div]:text-xs [&>button]:h-[22px]",
        md: "[&_input]:h-8 [&_input]:px-4 [&_input]:text-sm [&>div]:h-8 [&>div]:px-4 [&>div]:text-sm [&>button]:h-[30px]",
        lg: "[&_input]:h-12 [&_input]:px-7 [&_input]:text-md [&>div]:h-12 [&>div]:px-7 [&>div]:text-md [&>button]:h-[46px]",
      },
    },
    defaultVariants: {
      size: "lg",
    },
  },
);

const inputGroupAddonVariants = cva(
  "flex items-center justify-center whitespace-nowrap border border-input bg-prominent text-muted-foreground",
  {
    variants: {
      size: {
        sm: "h-6 px-3 text-xs",
        md: "h-8 px-4 text-sm",
        lg: "h-12 px-7 text-md",
      },
    },
    defaultVariants: {
      size: "lg",
    },
  },
);

export interface InputGroupProps
  extends
    React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof inputGroupVariants> {}

const InputGroup = React.forwardRef<HTMLDivElement, InputGroupProps>(
  ({ className, size, ...props }, ref) => (
    <div
      ref={ref}
      className={cn(inputGroupVariants({ size, className }))}
      {...props}
    />
  ),
);
InputGroup.displayName = "InputGroup";

export interface InputGroupAddonProps
  extends
    React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof inputGroupAddonVariants> {}

const InputGroupAddon = React.forwardRef<HTMLDivElement, InputGroupAddonProps>(
  ({ className, size, ...props }, ref) => (
    <div
      ref={ref}
      className={cn(inputGroupAddonVariants({ size, className }))}
      {...props}
    />
  ),
);
InputGroupAddon.displayName = "InputGroupAddon";

export {
  InputGroup,
  InputGroupAddon,
  inputGroupVariants,
  inputGroupAddonVariants,
};
