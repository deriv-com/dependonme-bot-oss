import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { ChevronRight } from "lucide-react";

import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-full text-sm font-extrabold ring-offset-background transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        brand: "bg-primary text-on-primary hover:bg-primary-hover",
        black:
          "bg-prominent-inverse text-on-prominent-inverse hover:bg-secondary-hover",
        "black-static": "bg-slate-1200 text-slate-50 hover:bg-slate-1200/80",
        white:
          "bg-prominent text-on-prominent hover:bg-secondary-hover-inverse",
        "white-static": "bg-slate-50 text-slate-1200 hover:bg-slate-50/80",
        outline:
          "border border-border-prominent text-on-prominent bg-background hover:bg-secondary-subtle",
        "outline-black":
          "border border-slate-1200 text-slate-1200  bg-background hover:bg-slate-1200/10",
        "outline-white":
          "border border-slate-50 text-slate-50  bg-background hover:bg-slate-50/10",
        "outline-inverse":
          "border border-border-prominent-inverse text-on-prominent-inverse bg-background hover:bg-secondary-subtle-inverse",
        ghost: "text-on-prominent hover:bg-secondary-subtle",
        "ghost-inverse":
          "text-on-prominent-inverse hover:bg-secondary-subtle-inverse",
        "ghost-black": "text-slate-1200 hover:bg-slate-1200/10",
        "ghost-white": "text-slate-50 hover:bg-slate-50/10",
        buy: "bg-buy text-on-primary hover:bg-buy-hover",
        sell: "bg-sell text-on-primary hover:bg-sell-hover",
        link: "text-primary underline-offset-4 hover:underline",
      },
      size: {
        sm: "h-6 rounded-full px-3 text-xs",
        md: "h-8 rounded-full px-4 text-sm",
        lg: "h-12 rounded-full px-7 text-md",
        xl: "h-16 rounded-full px-8 text-lg",
        "icon-sm": "h-6 w-6",
        "icon-md": "h-8 w-8",
        "icon-lg": "h-12 w-12",
        "icon-xl": "h-16 w-16",
      },
    },
    defaultVariants: {
      variant: "brand",
      size: "md",
    },
  },
);

export interface ButtonProps
  extends
    React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, children, ...props }, ref) => {
    const Comp = asChild ? Slot : "button";
    return (
      <Comp
        className={cn(buttonVariants({ variant, size, className }))}
        ref={ref}
        {...props}
      >
        {asChild ? (
          children
        ) : (
          <>
            {children}
            {variant === "link" && <ChevronRight />}
          </>
        )}
      </Comp>
    );
  },
);
Button.displayName = "Button";

export { Button, buttonVariants };
