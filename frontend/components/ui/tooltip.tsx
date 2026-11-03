import * as React from "react";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";

import { cn } from "@/lib/utils";

const TooltipProvider = TooltipPrimitive.Provider;

const Tooltip = ({
  children,
  ...props
}: React.ComponentPropsWithoutRef<typeof TooltipPrimitive.Root>) => {
  const [open, setOpen] = React.useState(false);
  const [isTouch, setIsTouch] = React.useState(false);

  React.useEffect(() => {
    const onTouch = () => setIsTouch(true);
    document.addEventListener("touchstart", onTouch, { once: true });
    return () => document.removeEventListener("touchstart", onTouch);
  }, []);

  // Close on outside click for touch devices
  React.useEffect(() => {
    if (!isTouch || !open) return;

    const onOutsideClick = (e: Event) => {
      const target = e.target as HTMLElement;
      if (
        !target.closest("[data-radix-popper-content-wrapper]") &&
        !target.closest("[data-state]")
      ) {
        setOpen(false);
      }
    };

    const timer = setTimeout(() => {
      document.addEventListener("touchend", onOutsideClick);
      document.addEventListener("click", onOutsideClick);
    }, 50);

    return () => {
      clearTimeout(timer);
      document.removeEventListener("touchend", onOutsideClick);
      document.removeEventListener("click", onOutsideClick);
    };
  }, [isTouch, open]);

  return (
    <TooltipPrimitive.Root
      open={open}
      onOpenChange={(o) => !isTouch && setOpen(o)}
      {...props}
    >
      {React.Children.map(children, (child) =>
        React.isValidElement(child) && child.type === TooltipTrigger
          ? React.cloneElement(child as React.ReactElement, {
              onClick: (e: React.MouseEvent) => {
                if (isTouch) setOpen((prev) => !prev);
                (
                  child.props as { onClick?: (e: React.MouseEvent) => void }
                ).onClick?.(e);
              },
            })
          : child,
      )}
    </TooltipPrimitive.Root>
  );
};

const TooltipTrigger = TooltipPrimitive.Trigger;

const TooltipContent = React.forwardRef<
  React.ElementRef<typeof TooltipPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof TooltipPrimitive.Content>
>(({ className, sideOffset = 4, ...props }, ref) => (
  <TooltipPrimitive.Content
    ref={ref}
    sideOffset={sideOffset}
    className={cn(
      "z-50 overflow-hidden rounded-md border bg-prominent-inverse px-3 py-1.5 text-sm text-on-prominent-inverse shadow-md animate-in fade-in-0 zoom-in-95 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2 origin-[--radix-tooltip-content-transform-origin]",
      className,
    )}
    {...props}
  />
));
TooltipContent.displayName = TooltipPrimitive.Content.displayName;

export { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider };
