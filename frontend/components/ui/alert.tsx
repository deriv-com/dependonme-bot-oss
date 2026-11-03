import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import {
  CheckCircle2,
  AlertTriangle,
  Info,
  AlertCircle,
  type LucideIcon,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { Button } from "./button";

const alertVariants = cva("relative w-full rounded-lg flex gap-3 items-start", {
  variants: {
    variant: {
      default: "bg-surface-primary text-on-prominent",
      danger: "bg-danger text-on-prominent",
      info: "bg-info text-on-prominent",
      success: "bg-success text-on-prominent",
      warning: "bg-warning text-on-prominent",
    },
    size: {
      sm: "px-4 py-3",
      md: "px-4 py-3",
    },
  },
  defaultVariants: {
    variant: "default",
    size: "sm",
  },
});

const alertIconVariants: Record<
  NonNullable<VariantProps<typeof alertVariants>["variant"]>,
  { icon: LucideIcon; className: string; fixed: boolean }
> = {
  default: { icon: CheckCircle2, className: "text-on-prominent", fixed: false },
  danger: { icon: AlertTriangle, className: "text-on-danger", fixed: true },
  info: { icon: Info, className: "text-on-info", fixed: true },
  success: { icon: CheckCircle2, className: "text-on-success", fixed: true },
  warning: { icon: AlertCircle, className: "text-on-warning", fixed: true },
};

export interface AlertAction {
  label: string;
  onClick?: () => void;
}

export interface AlertProps
  extends
    React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof alertVariants> {
  icon?: React.ReactNode;
  hideIcon?: boolean;
  customContent?: React.ReactNode;
  actions?: AlertAction[];
}

const Alert = React.forwardRef<HTMLDivElement, AlertProps>(
  (
    {
      className,
      variant = "default",
      size = "sm",
      icon,
      hideIcon = false,
      customContent,
      actions,
      children,
      ...props
    },
    ref,
  ) => {
    const iconConfig = alertIconVariants[variant ?? "default"];
    const IconComponent = iconConfig.icon;
    const iconSize = size === "md" ? 20 : 16;
    const iconTopPadding = size === "md" ? "pt-1" : "pt-0.5";

    // Only allow custom icons for non-fixed variants (default, destructive)
    const showCustomIcon = icon !== undefined && !iconConfig.fixed;

    return (
      <div
        ref={ref}
        role="alert"
        className={cn(alertVariants({ variant, size }), className)}
        {...props}
      >
        {!hideIcon && (
          <div className={cn("flex items-start shrink-0", iconTopPadding)}>
            {showCustomIcon ? (
              icon
            ) : (
              <IconComponent
                className={cn(iconConfig.className)}
                size={iconSize}
              />
            )}
          </div>
        )}
        <div className="flex-1 flex flex-col gap-1">
          {children}
          {customContent}
          {actions && actions.length > 0 && (
            <div className="flex items-center gap-0">
              {actions.map((action, index) => (
                <Button
                  key={index}
                  variant="ghost-black"
                  size={size === "md" ? "lg" : "md"}
                  onClick={action.onClick}
                  className="font-medium"
                >
                  {action.label}
                </Button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  },
);
Alert.displayName = "Alert";

const alertTitleVariants = cva(
  "font-bold leading-normal tracking-tight truncate",
  {
    variants: {
      size: {
        sm: "text-sm",
        md: "text-lg",
      },
    },
    defaultVariants: {
      size: "sm",
    },
  },
);

export interface AlertTitleProps
  extends
    React.HTMLAttributes<HTMLHeadingElement>,
    VariantProps<typeof alertTitleVariants> {}

const AlertTitle = React.forwardRef<HTMLParagraphElement, AlertTitleProps>(
  ({ className, size, ...props }, ref) => (
    <h5
      ref={ref}
      className={cn(alertTitleVariants({ size }), className)}
      {...props}
    />
  ),
);
AlertTitle.displayName = "AlertTitle";

const alertDescriptionVariants = cva("font-normal leading-normal", {
  variants: {
    size: {
      sm: "text-sm",
      md: "text-base",
    },
  },
  defaultVariants: {
    size: "sm",
  },
});

export interface AlertDescriptionProps
  extends
    React.HTMLAttributes<HTMLParagraphElement>,
    VariantProps<typeof alertDescriptionVariants> {}

const AlertDescription = React.forwardRef<
  HTMLParagraphElement,
  AlertDescriptionProps
>(({ className, size, ...props }, ref) => (
  <div
    ref={ref}
    className={cn(alertDescriptionVariants({ size }), className)}
    {...props}
  />
));
AlertDescription.displayName = "AlertDescription";

export { Alert, AlertTitle, AlertDescription, alertVariants };
